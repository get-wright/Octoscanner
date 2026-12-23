//! Limits and trace steps shared by the taint solver and its callers.

use octo_core::{ByteSpan, FileId, TraceStepKind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Resource limits controlling taint solving.
#[derive(Copy, Clone, Debug)]
pub struct TaintLimits<'a> {
    /// Maximum times any basic block may be processed during CFG fixpoint (default `100`). The
    /// fixpoint has this many for each of the two orders it may try, and as many again for better
    /// traces of the taint it has found.
    pub max_cfg_iters: u32,
    /// Maximum fixed-point rounds for cyclic/mutually recursive SCCs (default `16`).
    pub max_scc_rounds: u32,
    /// Maximum recursive field/container taint shape depth (default `8`).
    pub max_shape_depth: u32,
    /// Maximum targets joined at a polymorphic call site (default `32`).
    pub max_polymorphic_targets: u32,
    /// Maximum trace steps retained per taint origin (default `32`).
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
            max_cfg_iters: 100,
            max_scc_rounds: 16,
            max_shape_depth: 8,
            max_polymorphic_targets: 32,
            max_trace_hops: 32,
            deadline: None,
            cancel: None,
            find_lost_taint: false,
        }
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
