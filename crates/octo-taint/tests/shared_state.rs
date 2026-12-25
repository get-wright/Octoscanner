//! The solver shares the taint of unchanged variables between block states instead of copying it.

mod allocations;
mod slow_loop;

use allocations::allocated_by;
use octo_taint::TaintLimits;
use slow_loop::SlowLoop;

#[test]
fn a_loop_does_not_copy_its_state_on_every_visit() {
    let program = SlowLoop::new(0);
    let limits = TaintLimits {
        max_cfg_iters: 20,
        ..TaintLimits::default()
    };
    let (bytes, out) = allocated_by(|| program.solve(&limits));
    let megabytes = bytes / 1_000_000;
    assert_eq!(out.findings.len(), 1);
    // 54 if only the taint that a pass changes is copied, 82 if all of it is.
    assert!(megabytes < 60, "allocated {megabytes} MB");
}
