//! RETAINED PROFILING PROBE, not scanner runtime architecture.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::RefCell,
    collections::BTreeMap,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};
static ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
struct Counting;
#[global_allocator]
static ALLOCATOR: Counting = Counting;
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ENABLED.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if ENABLED.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ENABLED.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[derive(Default, serde::Serialize)]
struct Stat {
    calls: u64,
    ns: u64,
    rust_alloc_calls: u64,
    rust_requested_bytes: u64,
}
thread_local! {
    static STATS: RefCell<BTreeMap<&'static str, Stat>> = const { RefCell::new(BTreeMap::new()) };
    static COUNTS: RefCell<BTreeMap<&'static str, u64>> = const { RefCell::new(BTreeMap::new()) };
    static FILES: RefCell<Vec<serde_json::Value>> = const { RefCell::new(Vec::new()) };
}
pub fn init() {
    ENABLED.store(
        std::env::var_os("SAST_PROFILE_ALLOC").is_some(),
        Ordering::Relaxed,
    );
}
pub struct Timer {
    label: &'static str,
    start: Instant,
    alloc: u64,
    bytes: u64,
}
pub fn timer(label: &'static str) -> Timer {
    Timer {
        label,
        start: Instant::now(),
        alloc: ALLOCS.load(Ordering::Relaxed),
        bytes: BYTES.load(Ordering::Relaxed),
    }
}
impl Drop for Timer {
    fn drop(&mut self) {
        let ns = self.start.elapsed().as_nanos() as u64;
        let alloc = ALLOCS.load(Ordering::Relaxed) - self.alloc;
        let bytes = BYTES.load(Ordering::Relaxed) - self.bytes;
        STATS.with(|stats| {
            let mut stats = stats.borrow_mut();
            let stat = stats.entry(self.label).or_default();
            stat.calls += 1;
            stat.ns += ns;
            stat.rust_alloc_calls += alloc;
            stat.rust_requested_bytes += bytes;
        });
    }
}
pub fn count(label: &'static str, amount: u64) {
    COUNTS.with(|counts| *counts.borrow_mut().entry(label).or_default() += amount);
}
pub fn file(path: &str, elapsed: u64, warnings_before: usize, warnings_after: usize) {
    FILES.with(|files| files.borrow_mut().push(serde_json::json!({"file":path,"ns":elapsed,"warnings_before":warnings_before,"warnings_after":warnings_after})));
}
pub fn finish() {
    if let Some(path) = std::env::var_os("SAST_PROFILE_OUTPUT") {
        ENABLED.store(false, Ordering::Relaxed);
        let mut value = serde_json::json!({"allocation_counting":std::env::var_os("SAST_PROFILE_ALLOC").is_some(),"nested_timers_are_inclusive":true});
        STATS.with(|stats| value["timers"] = serde_json::to_value(&*stats.borrow()).unwrap());
        COUNTS.with(|counts| value["counts"] = serde_json::to_value(&*counts.borrow()).unwrap());
        FILES.with(|files| value["files"] = serde_json::to_value(&*files.borrow()).unwrap());
        std::fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    }
}
