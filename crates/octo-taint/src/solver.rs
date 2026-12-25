//! Limits and trace steps shared by the taint solver and its callers.

use octo_core::{ByteSpan, FileId, TraceStepKind, limits, memory};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Resource limits controlling taint solving.
#[derive(Copy, Clone, Debug)]
pub struct TaintLimits<'a> {
    /// Maximum times any basic block may be processed during CFG fixpoint. The
    /// fixpoint has this many for each of the two orders it may try, and as many again for better
    /// traces of the taint it has found.
    pub max_cfg_iters: u32,
    /// Maximum bytes that the solve of one function may use. Needs the allocator
    /// [`Counted`](octo_core::memory::Counted).
    pub max_function_memory: usize,
    /// Maximum fixed-point rounds for cyclic/mutually recursive SCCs.
    pub max_scc_rounds: u32,
    /// Maximum recursive field/container taint shape depth.
    pub max_shape_depth: u32,
    /// Maximum targets joined at a polymorphic call site.
    pub max_polymorphic_targets: u32,
    /// Maximum trace steps retained per taint origin.
    pub max_trace_hops: u32,
    /// Instant after which the cross-file solve stops, keeping what it found (default none).
    pub deadline: Option<Instant>,
    /// Flag that stops the cross-file solve when set (default none).
    pub cancel: Option<&'a AtomicBool>,
    /// Whether to run the lost-taint pass, which reports where tainted data leaves the analyzed
    /// code (default `false`: it can add half again to the time of a scan).
    pub find_lost_taint: bool,
}

impl TaintLimits<'_> {
    /// Whether the deadline has passed or cancellation was requested.
    pub(crate) fn should_stop(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
            || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

impl Default for TaintLimits<'_> {
    fn default() -> Self {
        Self {
            max_cfg_iters: limits::MAX_CFG_ITERS,
            max_function_memory: limits::MAX_FUNCTION_MEMORY,
            max_scc_rounds: limits::MAX_SCC_ROUNDS,
            max_shape_depth: limits::MAX_SHAPE_DEPTH,
            max_polymorphic_targets: limits::MAX_POLYMORPHIC_TARGETS,
            max_trace_hops: limits::MAX_TRACE_HOPS,
            deadline: None,
            cancel: None,
            find_lost_taint: false,
        }
    }
}

/// Why the solve of a function ends early.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Stop {
    /// The whole scan has to stop.
    Scan,
    /// The function has used all the memory it may use. The scan goes on without the rest of it.
    Memory,
}

/// Says when the solve of one function has to end. Made when it begins.
pub(crate) struct FunctionLimits<'a> {
    limits: TaintLimits<'a>,
    memory_before: isize,
}

impl<'a> FunctionLimits<'a> {
    pub(crate) fn new(limits: &TaintLimits<'a>) -> Self {
        Self {
            limits: *limits,
            memory_before: memory::in_use(),
        }
    }

    /// Asked before every instruction, because a block of a generated function can be very long.
    pub(crate) fn check(&self) -> ControlFlow<Stop> {
        if self.limits.should_stop() {
            return ControlFlow::Break(Stop::Scan);
        }
        // One thread solves the function from start to end, so what others do does not count.
        let used = memory::in_use().wrapping_sub(self.memory_before);
        if used > self.limits.max_function_memory as isize {
            return ControlFlow::Break(Stop::Memory);
        }
        ControlFlow::Continue(())
    }
}

/// Unformatted trace step emitted by `octo-taint`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct TaintTraceStep {
    pub kind: TraceStepKind,
    pub file: FileId,
    pub span: ByteSpan,
    pub message: String,
}
