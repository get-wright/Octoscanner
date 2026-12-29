//! A function that needs too much memory ends early and is reported. What was found until then
//! stays, and everything else is analysed in full.

mod memory_workspace;

use memory_workspace::{InMemoryWatchAdapter, PollAndApply};
use octo_cli::engine::{EngineConfig, WorkspaceEngine};
use octo_core::{IncompleteCode, IncompleteDiagnostic, ScanReport};
use octo_match::RuleSource;

const RULES: [RuleSource<'_>; 1] = [RuleSource {
    file: "rules.yaml",
    content: "rules: [{id: r, languages: [python], severity: ERROR, message: m, mode: taint, \
              pattern-sources: [{pattern: src()}], pattern-sinks: [{pattern: sink(...)}]}]",
}];

/// Adds `sources` sources to one variable, which then holds all of them at once.
fn collect(sources: usize) -> String {
    let more = "    if x:\n        a = a + src()\n".repeat(sources);
    format!("def collect(x):\n    a = src()\n    sink(a)\n{more}    sink(a)\n    return a\n")
}

fn engine(adapter: &InMemoryWatchAdapter, jobs: usize) -> WorkspaceEngine {
    let config = EngineConfig {
        max_function_memory: 256 * 1024,
        jobs,
        ..EngineConfig::default()
    };
    WorkspaceEngine::initialize(config, &RULES, adapter).unwrap()
}

fn places(report: &ScanReport) -> Vec<(&str, u32)> {
    let findings = report.findings.iter();
    findings.map(|f| (&*f.file, f.start_line)).collect()
}

/// The files with a function that ended early.
fn ended_early(report: &ScanReport) -> Vec<&str> {
    let notes = report.completeness.diagnostics.iter();
    notes
        .filter(|note| note.code == IncompleteCode::FunctionMemoryBudgetExceeded)
        .map(|note| &*note.file)
        .collect()
}

#[test]
fn a_function_that_needs_too_much_memory_ends_early_and_is_reported() {
    let caller = "from large import collect\ndef call():\n    sink(collect(1))\n    sink(src())\n";
    let mut adapter = InMemoryWatchAdapter::from_files([
        ("caller.py", caller),
        ("large.py", &collect(150)),
        ("small.py", &collect(20)),
    ]);
    let engine_with_one_thread = engine(&adapter, 1);
    let first = &engine_with_one_thread.last_result().report;
    // Where the taint would come after the end, it is lost: line 304 of `large.py`, and line 3 of
    // its caller. The note says so.
    let found = [
        ("caller.py", 4),
        ("large.py", 3),
        ("small.py", 3),
        ("small.py", 44),
    ];
    assert_eq!(places(first), found);
    assert_eq!(ended_early(first), ["large.py"]);
    assert!(!first.completeness.complete);

    // The report is the same with more threads, and after edits.
    let mut watched = engine(&adapter, 4);
    let report = |engine: &WorkspaceEngine| format!("{:?}", engine.last_result().report);
    assert_eq!(report(&watched), format!("{first:?}"));
    let edits = [
        ("large.py", collect(20), 0),
        ("large.py", collect(150), 1),
        ("large.py", collect(151), 1),
        ("caller.py", format!("{caller}    sink(src())\n"), 1),
    ];
    for (file, code, notes) in edits {
        adapter.write(file, code);
        watched.poll_and_apply(&mut adapter);
        let new = engine(&adapter, 1);
        assert_eq!(report(&watched), report(&new));
        assert_eq!(ended_early(&new.last_result().report).len(), notes);
    }
}

#[test]
fn the_search_for_lost_taint_has_the_same_limit() {
    let adapter = InMemoryWatchAdapter::from_files([("large.py", &collect(150))]);
    let config = EngineConfig {
        max_function_memory: 10 * 1024,
        report_lost_taint: true,
        ..EngineConfig::default()
    };
    let engine = WorkspaceEngine::initialize(config, &RULES, &adapter).unwrap();
    let notes = &engine.last_result().report.completeness.diagnostics;
    // The notes of the search have no rule.
    let is_from_search = |note: &IncompleteDiagnostic| {
        note.code == IncompleteCode::FunctionMemoryBudgetExceeded && note.rule.is_none()
    };
    assert!(notes.iter().any(is_from_search), "{notes:?}");
}

/// The report of one file under a limit of so many KiB.
fn scan_with_limit(kib: usize, code: &str) -> ScanReport {
    scan_files_with_limit(kib, "python", &[("main.py", code)])
}

fn scan_files_with_limit(kib: usize, language: &str, files: &[(&str, &str)]) -> ScanReport {
    let config = EngineConfig {
        max_function_memory: kib * 1024,
        ..EngineConfig::default()
    };
    let rules = RULES[0].content.replace("python", language);
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules,
    }];
    let files = InMemoryWatchAdapter::from_files(files.iter().copied());
    let engine = WorkspaceEngine::initialize(config, &rules, &files).unwrap();
    engine.last_result().report.as_ref().clone()
}

/// Each variable gets the same 200 origins on a way of its own.
#[test]
fn the_steps_of_the_traces_count() {
    let ways: String = (0..10)
        .map(|var| {
            format!(
                "    v{var} = a\n{}",
                format!("    w = v{var}\n    v{var} = w\n").repeat(14)
            )
        })
        .collect();
    let sources = ["src()"; 200].join(", ");
    let code = format!("def f():\n    sink(src())\n    a = [{sources}]\n{ways}    sink(a)\n");
    let report = scan_with_limit(2048, &code);
    assert_eq!(ended_early(&report), ["main.py"]);
    assert_eq!(places(&report), [("main.py", 2)]);
}

/// The traces are copied for each of the 16 results, after the last step of the function.
#[test]
fn what_a_function_returns_counts() {
    let sources = ["src()"; 200].join(", ");
    let code = |results: usize| {
        let types = ["[]string"; 16][..results].join(", ");
        let values = ["a"; 16][..results].join(", ");
        format!(
            "package m\nfunc f() ({types}) {{\n\tsink(src())\n\ta := []string{{{sources}}}\n\treturn {values}\n}}\n"
        )
    };
    let notes = [(1, vec![]), (16, vec!["main.go"])];
    for (results, notes) in notes {
        let report = scan_files_with_limit(512, "go", &[("main.go", &code(results))]);
        assert_eq!(ended_early(&report), notes);
        assert_eq!(places(&report), [("main.go", 3)]);
    }
}

/// A `static` function in a header is another one in each file, but its sinks are at one place.
#[test]
fn a_sink_in_a_header_counts_once() {
    let header = format!(
        "static void put(long p) {{\n{}}}\n",
        "  sink(p);\n".repeat(10)
    );
    let user = |name: &str| format!("#include \"put.h\"\nvoid {name}(long p) {{ put(p); }}\n");
    let sources = ["src()"; 100].join(" + ");
    let main = format!(
        "void one(long p);\nvoid two(long p);\nvoid both(long p) {{ one(p); two(p); }}\n\
         void f() {{ both({sources}); }}\n"
    );
    let files = [
        ("put.h", &*header),
        ("one.c", &user("one")),
        ("two.c", &user("two")),
        ("main.c", &main),
    ];
    let report = scan_files_with_limit(640, "c", &files);
    assert_eq!(ended_early(&report), [""; 0]);
    assert_eq!(report.findings.len(), 1000);
}

/// The call copies all origins for each of the 60 fields, but needs only one copy at a time. More
/// than 16 fields of one parameter are not told apart.
#[test]
fn many_paths_to_a_sink_do_not_end_the_caller() {
    let fields: Vec<_> = (0..60)
        .map(|field| format!("q{}.x{field}", field % 4))
        .collect();
    let sources = ["src()"; 200].join(", ");
    let code = format!(
        "def many(q0, q1, q2, q3):\n    sink([{}])\ndef f(p):\n    a = [p, {sources}]\n    many(a, a, a, a)\n    sink(src())\n",
        fields.join(", ")
    );
    let report = scan_with_limit(512, &code);
    assert_eq!(ended_early(&report), [""; 0]);
    assert_eq!(places(&report), [("main.py", 2), ("main.py", 6)]);
}

/// Each block has its own copy of all fields, also of those that are clean.
#[test]
fn fields_count() {
    let fields: String = (0..200)
        .map(|field| format!("    a.x{field} = \"k\"\n    if x:\n        g()\n"))
        .collect();
    let code = format!("def f(x):\n    a = src()\n    sink(a)\n{fields}    sink(a)\n");
    let report = scan_with_limit(1024, &code);
    assert_eq!(ended_early(&report), ["main.py"]);
    assert_eq!(places(&report), [("main.py", 3)]);
}

/// How the same steps look in one language. `V` and `W` stand for variables and `N` for a number
/// that no other step has, `MANY` for many sources.
struct Language {
    name: &'static str,
    extension: &'static str,
    /// An unrelated file.
    other: &'static str,
    /// The functions in the first file, which the function in the second one calls.
    called: &'static str,
    start: &'static str,
    steps: &'static [&'static str],
    end: &'static str,
}

const LANGUAGES: [Language; 4] = [
    Language {
        name: "python",
        extension: "py",
        other: "x = 1\n",
        called: "def add(p):\n    q = p + src()\n    sink(p)\n    return q\n\
                 def keep(p, q):\n    sink(q)\n    sink(p)\n    sink(p + q)\n    return p\n",
        start: "from called import add, keep\ndef f(a, b, c, x):\n",
        steps: &[
            "    V = src()\n",
            "    V = [MANY, W]\n",
            "    if x:\n        V = V + W\n",
            "    if x:\n        V = V + src()\n",
            "    while x:\n        V = V + W\n        W = W + src()\n",
            "    sink(V)\n",
            "    sink(V + W)\n",
            "    V = add(W)\n",
            "    V = keep(V, W)\n",
            "    def hN():\n        sink(V)\n    hN()\n",
            "    V.xN = W\n",
            "    V = W\n    W = V\n",
        ],
        end: "    return a\n",
    },
    Language {
        name: "go",
        extension: "go",
        other: "package m\n",
        called: "package m\nfunc add(p string) string {\n\tq := p + src()\n\tsink(p)\n\treturn q\n}\n\
                 func keep(p, q string) string {\n\tsink(q)\n\tsink(p)\n\tsink(p + q)\n\treturn p\n}\n",
        start: "package m\nfunc f(a, b, c string, x bool) string {\n",
        steps: &[
            "\tV = src()\n",
            "\tV = MANY + W\n",
            "\tif x {\n\t\tV = V + W\n\t}\n",
            "\tif x {\n\t\tV = V + src()\n\t}\n",
            "\tfor x {\n\t\tV = V + W\n\t\tW = W + src()\n\t}\n",
            "\tsink(V)\n",
            "\tsink(V + W)\n",
            "\tV = add(W)\n",
            "\tV = keep(V, W)\n",
            "\thN := func() { sink(V) }\n\thN()\n",
            "\tV.xN = W\n",
            "\tV = W\n\tW = V\n",
        ],
        end: "\treturn a\n}\n",
    },
    Language {
        name: "c",
        extension: "c",
        other: "int x;\n",
        called: "long add(long p) { long q = p + src(); sink(p); return q; }\n\
                 long keep(long p, long q) { sink(q); sink(p); sink(p + q); return p; }\n",
        start: "long add(long p);\nlong keep(long p, long q);\nlong f(long a, long b, long c, int x) {\n",
        steps: C_STEPS,
        end: "  return a;\n}\n",
    },
    Language {
        name: "cpp",
        extension: "cpp",
        other: "int x;\n",
        called: "long add(long p) { long q = p + src(); sink(p); return q; }\n\
                 long keep(long p, long q) { sink(q); sink(p); sink(p + q); return p; }\n",
        start: "long add(long p);\nlong keep(long p, long q);\nlong f(long a, long b, long c, int x) {\n  \
                auto h = [&]() { sink(a); a = a + b; };\n",
        steps: C_STEPS,
        end: "  h();\n  return a;\n}\n",
    },
];

const C_STEPS: &[&str] = &[
    "  V = src();\n",
    "  V = MANY + W;\n",
    "  if (x) V = V + W;\n",
    "  if (x) V = V + src();\n",
    "  while (x) { V = V + W; W = W + src(); }\n",
    "  sink(V);\n",
    "  sink(V + W);\n",
    "  V = add(W);\n",
    "  V = keep(V, W);\n",
    "  V.xN = W;\n",
    "  V = W; W = V;\n",
];

const PROGRAMS: usize = 12;
const OTHERS: [usize; 3] = [1, 2, 5];

/// Where a function ends must not depend on the number that its file has: an unrelated file would
/// change the findings, and watch, which gives a new file the next number, would differ from a
/// cold scan.
#[test]
fn a_function_ends_at_the_same_place_with_other_files() {
    let mut random = 1_u32;
    let mut below = |limit: usize| {
        random = random.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (random >> 16) as usize % limit
    };
    let mut early = 0;
    for number in 0..PROGRAMS {
        let language = &LANGUAGES[number % LANGUAGES.len()];
        let file = |name: &str| format!("{name}.{}", language.extension);
        let many = ["src()"; 30].join(if language.name == "python" {
            ", "
        } else {
            " + "
        });
        let mut code = language.start.to_string();
        for step in 0..20 {
            let (first, second) = (below(3), below(3));
            let text = language.steps[below(language.steps.len())];
            let text = text.replace("MANY", &many);
            let text = text.replace('V', ["a", "b", "c"][first]);
            let text = text.replace('W', ["a", "b", "c"][second]);
            code += &text.replace('N', &step.to_string());
        }
        // Then in small steps, so that a small difference in what the function holds moves its end.
        code += &[language.steps[0], language.steps[5]]
            .concat()
            .replace('V', "c")
            .repeat(300);
        code += language.end;
        let rules = RULES[0].content.replace("python", language.name);
        let rules = [RuleSource {
            file: "rules.yaml",
            content: &rules,
        }];
        let config = EngineConfig {
            max_function_memory: 1024 * (50 + below(400)),
            jobs: 1,
            ..EngineConfig::default()
        };
        let engine = |adapter: &InMemoryWatchAdapter| {
            WorkspaceEngine::initialize(config.clone(), &rules, adapter).unwrap()
        };
        let result = |engine: &WorkspaceEngine| {
            let report = &engine.last_result().report;
            let findings = report.findings.iter().map(|finding| format!("{finding:?}"));
            let notes = &report.completeness.summary.degradation;
            findings.chain([format!("{notes:?}")]).collect::<Vec<_>>()
        };
        let program = [
            (file("called"), language.called),
            (file("main"), code.as_str()),
        ];

        let alone = engine(&InMemoryWatchAdapter::from_files(program.clone()));
        early += usize::from(!ended_early(&alone.last_result().report).is_empty());
        let alone = result(&alone);
        for others in OTHERS {
            // They come before the program, so its files get other numbers.
            let others = (0..others).map(|other| (file(&format!("a{other}")), language.other));
            let files = InMemoryWatchAdapter::from_files(others.chain(program.clone()));
            assert!(result(&engine(&files)) == alone, "{code}");
        }
        // Watch numbers the files as they come: here the second one before the first.
        let mut files = InMemoryWatchAdapter::from_files([(file("a"), language.other)]);
        let mut watched = engine(&files);
        for (name, content) in program
            .into_iter()
            .rev()
            .chain([(file("b"), language.other)])
        {
            files.write(name, content);
            watched.poll_and_apply(&mut files);
        }
        assert!(result(&watched) == alone, "{code}");
    }
    assert!(early > PROGRAMS / 4, "only {early} functions ended early");
}
