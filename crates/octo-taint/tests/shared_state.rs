//! The solver shares the taint of unchanged variables between block states instead of copying it.

mod slow_loop;

use octo_taint::TaintLimits;
use slow_loop::SlowLoop;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// Counts what each thread allocates. A rule is solved on one thread, so the count is exact.
struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.set(ALLOCATED.get() + layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn a_loop_does_not_copy_its_state_on_every_visit() {
    let program = SlowLoop::new(0);
    let limits = TaintLimits {
        max_cfg_iters: 20,
        ..TaintLimits::default()
    };
    let before = ALLOCATED.get();
    let out = program.solve(&limits);
    let megabytes = (ALLOCATED.get() - before) / 1_000_000;
    assert_eq!(out.findings.len(), 1);
    assert!(megabytes < 50, "allocated {megabytes} MB");
}
