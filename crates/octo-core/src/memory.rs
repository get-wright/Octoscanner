//! Counts the memory that each thread has in use, so that work can stop before it uses too much.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;

thread_local! {
    static IN_USE: Cell<isize> = const { Cell::new(0) };
}

/// The bytes that this thread has allocated, less those that it has freed. Only the difference
/// between two calls means something, because a thread may free what another one allocated.
///
/// Always 0 in a program whose global allocator is not [`Counted`].
pub fn in_use() -> isize {
    IN_USE.get()
}

fn count(bytes: isize) {
    IN_USE.set(IN_USE.get().wrapping_add(bytes));
}

/// The allocator `A`, with a count for [`in_use`]. What is counted is what the program asks for,
/// not what `A` takes for it, so the count is the same on every run.
pub struct Counted<A>(pub A);

// SAFETY: every call goes to `A` as it is. Counting neither allocates nor panics.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Counted<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { self.0.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size as isize - layout.size() as isize);
        unsafe { self.0.realloc(ptr, layout, new_size) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;

    #[test]
    fn counts_what_is_in_use() {
        let allocator = Counted(System);
        let layout = |size| Layout::from_size_align(size, 8).unwrap();
        let before = in_use();
        // SAFETY: no size is zero, and each pointer is used with the layout that it has.
        unsafe {
            let first = allocator.alloc(layout(100));
            let second = allocator.alloc_zeroed(layout(50));
            assert_eq!(in_use() - before, 150);
            let first = allocator.realloc(first, layout(100), 300);
            assert_eq!(in_use() - before, 350);
            allocator.dealloc(first, layout(300));
            assert_eq!(in_use() - before, 50);
            allocator.dealloc(second, layout(50));
        }
        assert_eq!(in_use(), before);
    }
}
