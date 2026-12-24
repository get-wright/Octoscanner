//! Counts what each thread allocates. A rule is solved on one thread, so the count is exact, and
//! it measures how far the solver has come the same way on any machine.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Instant;

struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    /// The bytes in use, and the most there have been.
    static HELD: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    static PAUSE: Cell<Option<(usize, Instant)>> = const { Cell::new(None) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.set(ALLOCATED.get() + layout.size());
        let (held, most) = HELD.get();
        let held = held + layout.size();
        HELD.set((held, most.max(held)));
        if let Some((at, until)) = PAUSE.get()
            && ALLOCATED.get() >= at
            && let Some(left) = until.checked_duration_since(Instant::now())
        {
            PAUSE.set(None);
            std::thread::sleep(left);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let (held, most) = HELD.get();
        HELD.set((held.saturating_sub(layout.size()), most));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The most bytes `work` holds at once.
#[allow(dead_code, reason = "not every test binary with this module needs it")]
pub fn held_by<T>(work: impl FnOnce() -> T) -> (usize, T) {
    let (before, _) = HELD.get();
    HELD.set((before, before));
    let result = work();
    (HELD.get().1 - before, result)
}

/// The bytes `work` allocates.
#[allow(dead_code, reason = "not every test binary with this module needs it")]
pub fn allocated_by<T>(work: impl FnOnce() -> T) -> (usize, T) {
    let before = ALLOCATED.get();
    let result = work();
    (ALLOCATED.get() - before, result)
}

/// Runs `work`, which sleeps until `until` once it has allocated `bytes`. `None` when it had not
/// come that far by then.
#[allow(dead_code, reason = "not every test binary with this module needs it")]
pub fn paused_after<T>(bytes: usize, until: Instant, work: impl FnOnce() -> T) -> Option<T> {
    PAUSE.set(Some((ALLOCATED.get() + bytes, until)));
    let result = work();
    PAUSE.take().is_none().then_some(result)
}
