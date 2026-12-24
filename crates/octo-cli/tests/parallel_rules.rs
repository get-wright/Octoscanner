//! Watch solves the taint rules of an edit at the same time, in every language. In Go, C and C++,
//! where the next edit solves them again, it keeps little of a rule once it is solved.
//!
//! The allocator of this test program counts, and makes two threads wait for each other, so the
//! tests do not depend on how fast they are.

mod memory_workspace;

use memory_workspace::{InMemoryWatchAdapter, PollAndApply};
use octo_cli::engine::{EngineConfig, WorkspaceEngine};
use octo_match::RuleSource;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Far more than a worker needs to start, and far less than solving one rule takes.
const ALLOCATIONS_OF_A_BUSY_WORKER: usize = 2_000;

static MEETING: AtomicBool = AtomicBool::new(false);
static ARRIVED: AtomicUsize = AtomicUsize::new(0);
static NOBODY_CAME: AtomicBool = AtomicBool::new(false);

thread_local! {
    static IS_TEST_THREAD: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    /// The bytes in use, and the most there have been.
    static HELD: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

struct MeetingAllocator;

/// Holds a worker that is busy until a second one is. The time limit only ends a failing test.
fn wait_for_a_second_worker() {
    if !MEETING.load(Ordering::SeqCst) || IS_TEST_THREAD.get() {
        return;
    }
    ALLOCATIONS.set(ALLOCATIONS.get() + 1);
    if ALLOCATIONS.get() != ALLOCATIONS_OF_A_BUSY_WORKER {
        return;
    }
    ARRIVED.fetch_add(1, Ordering::SeqCst);
    let start = Instant::now();
    while ARRIVED.load(Ordering::SeqCst) < 2 {
        if start.elapsed() > Duration::from_secs(20) {
            NOBODY_CAME.store(true, Ordering::SeqCst);
            return;
        }
        std::thread::yield_now();
    }
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for MeetingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        wait_for_a_second_worker();
        let (held, most) = HELD.get();
        let held = held + layout.size();
        HELD.set((held, most.max(held)));
        // SAFETY: the caller meets the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let (held, most) = HELD.get();
        HELD.set((held.saturating_sub(layout.size()), most));
        // SAFETY: `pointer` comes from `alloc` above, with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: MeetingAllocator = MeetingAllocator;

const RULES: &str = r#"
rules:
  - id: first
    languages: [python, go, c, cpp]
    mode: taint
    message: tainted value reaches sink
    severity: ERROR
    pattern-sources: [{pattern: src()}]
    pattern-sinks: [{pattern: sink(...)}]
  - id: second
    languages: [python, go, c, cpp]
    mode: taint
    message: tainted value reaches sink
    severity: ERROR
    pattern-sources: [{pattern: src()}]
    pattern-sinks: [{pattern: sink(...)}]
"#;

/// A chain of functions from a source to a sink, long enough to keep a worker busy.
fn chain(first_line: &str, function: impl Fn(&str, &str) -> String) -> String {
    let mut code = format!("{first_line}\n{}", function("f0", "sink(p)"));
    for i in 1..100 {
        code += &function(&format!("f{i}"), &format!("f{}(p)", i - 1));
    }
    code + &function("start", "f99(src())")
}

#[test]
fn watch_solves_two_rules_at_the_same_time() {
    IS_TEST_THREAD.set(true);
    let braces = |name: &str, call: &str| format!("void {name}(char *p) {{\n  {call};\n}}\n");
    let programs = [
        (
            "a.py",
            chain("#", |name, call| format!("def {name}(p):\n    {call}\n")),
        ),
        (
            "a.go",
            chain("package a", |name, call| {
                format!("func {name}(p string) {{\n\t{call}\n}}\n")
            }),
        ),
        ("a.c", chain("//", braces)),
        ("a.cpp", chain("//", braces)),
    ];
    for (file, code) in programs {
        let config = EngineConfig {
            jobs: 2,
            ..EngineConfig::default()
        };
        let rules = [RuleSource {
            file: "rules.yaml",
            content: RULES,
        }];
        let mut adapter = InMemoryWatchAdapter::from_files([(file, code.as_str())]);
        let mut engine = WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
        // With one file to parse, only the rules are left for the workers.
        adapter.write(file, code.replace("sink(p)", "sink(p, 1)"));

        ARRIVED.store(0, Ordering::SeqCst);
        MEETING.store(true, Ordering::SeqCst);
        let result = engine.poll_and_apply(&mut adapter);
        MEETING.store(false, Ordering::SeqCst);

        assert_eq!(result.report.findings.len(), 2, "{file}");
        assert_eq!(ARRIVED.load(Ordering::SeqCst), 2, "busy workers in {file}");
        assert!(!NOBODY_CAME.load(Ordering::SeqCst), "one by one in {file}");
    }
}

/// The most bytes that a watch of one file holds while it solves `rules` rules with one job.
fn held_while_solving(rules: usize, (file, code): (&str, &str)) -> usize {
    let mut rules_yaml = String::from("rules:\n");
    for i in 0..rules {
        rules_yaml += &format!(
            "  - {{id: rule{i}, languages: [go, c], mode: taint, message: m, severity: ERROR, \
             pattern-sources: [{{pattern: src()}}], pattern-sinks: [{{pattern: sink(...)}}]}}\n"
        );
    }
    let config = EngineConfig {
        jobs: 1,
        ..EngineConfig::default()
    };
    let rules = [RuleSource {
        file: "rules.yaml",
        content: &rules_yaml,
    }];
    let adapter = InMemoryWatchAdapter::from_files([(file, code)]);
    let before = HELD.get().0;
    HELD.set((before, before));
    WorkspaceEngine::initialize(config, &rules, &adapter).unwrap();
    HELD.get().1 - before
}

#[test]
fn a_solved_rule_does_not_hold_its_summaries() {
    IS_TEST_THREAD.set(true);
    // The summary of every function in the chain lists all sinks. The source has to be there for the
    // chain to be solved, but nothing is found.
    let sinks = "\tsink(p);\n".repeat(100);
    let mut chain = String::new();
    for i in 0..100 {
        chain += &format!("FUNC f{i}(PARAM) {{\n\tf{}(p);\n}}\n", i + 1);
    }
    chain += &format!("FUNC f100(PARAM) {{\n{sinks}}}\n");
    chain += "FUNC start(PARAM) {\n\tsrc();\n\tf0(p);\n}\n";
    let go =
        "package a\n".to_string() + &chain.replace("FUNC", "func").replace("PARAM", "p string");
    let c = chain.replace("FUNC", "void").replace("PARAM", "char *p");
    for program in [("a.go", go.as_str()), ("a.c", c.as_str())] {
        let one = held_while_solving(1, program);
        let eight = held_while_solving(8, program);
        assert!(
            eight < one * 2,
            "{}: {one} bytes for one rule, {eight} for eight",
            program.0
        );
    }
}
