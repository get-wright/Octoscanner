//! Watch solves the taint rules of an edit at the same time, in every language.
//!
//! The allocator of this test program makes two threads wait for each other, so the test does not
//! depend on how fast they are.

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
        // SAFETY: the caller meets the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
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
