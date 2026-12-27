//! The trace of a taint origin, shared between all the values the origin flows into.
//!
//! The solver holds a trace for every origin of every variable in every block, and most of them
//! start alike. A [`Trace`] is therefore a linked list from its last step to its first: copying
//! one, and adding a step to it, leave the steps before that in place.

use crate::held::{Held, NODE};
use crate::solver::TaintTraceStep;
use octo_core::TraceStepKind;
use std::cmp::Ordering;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(crate) struct Trace(Option<Arc<Node>>);

#[derive(Debug)]
struct Node {
    step: TaintTraceStep,
    /// Steps up to and including this one.
    len: usize,
    before: Trace,
    _held: Held,
}

impl Trace {
    /// The trace of an origin that has gone nowhere yet.
    pub(crate) fn new(first: TaintTraceStep) -> Self {
        Self(None).followed_by(first)
    }

    pub(crate) fn from_steps(steps: Vec<TaintTraceStep>) -> Self {
        steps.into_iter().fold(Self(None), Self::followed_by)
    }

    fn followed_by(self, step: TaintTraceStep) -> Self {
        Self(Some(Arc::new(Node {
            step,
            len: self.len() + 1,
            before: self,
            _held: Held::new(NODE),
        })))
    }

    pub(crate) fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |node| node.len)
    }

    /// The steps from the last to the first.
    fn backwards(&self) -> impl Iterator<Item = &Arc<Node>> {
        std::iter::successors(self.0.as_ref(), |node| node.before.0.as_ref())
    }

    /// This trace with `step` added, under the rules of [`push_trace_step`].
    pub(crate) fn with_step(
        &self,
        step: &TaintTraceStep,
        max_hops: usize,
        truncated: &mut bool,
    ) -> Self {
        let last = self.0.as_ref().map(|node| &node.step);
        if takes_step(last, self.len(), step, max_hops, truncated) {
            self.clone().followed_by(step.clone())
        } else {
            self.clone()
        }
    }

    /// [`is_better_trace`] for shared traces. Compares only the steps they do not share.
    pub(crate) fn is_better_than(&self, existing: &Self) -> bool {
        // From the back, the difference seen last is the first one in the traces.
        let mut text = Ordering::Equal;
        let mut whole = Ordering::Equal;
        self.len()
            .cmp(&existing.len())
            .then_with(|| {
                for (a, b) in self.backwards().zip(existing.backwards()) {
                    if Arc::ptr_eq(a, b) {
                        break;
                    }
                    text = step_text(&a.step).cmp(&step_text(&b.step)).then(text);
                    whole = a.step.cmp(&b.step).then(whole);
                }
                text.then(whole)
            })
            .is_lt()
    }

    /// Becomes the better trace of two origins that become one. If the two are equal, that is a copy:
    /// they come in the order of a map, which must not decide with whom steps are shared, as that
    /// changes what the function holds.
    pub(crate) fn take_better(&mut self, other: &Self) {
        if let (Some(a), Some(b)) = (&self.0, &other.0)
            && Arc::ptr_eq(a, b)
        {
            return;
        }
        if other.is_better_than(self) {
            *self = other.clone();
        } else if self == other {
            *self = Self::from_steps(self.to_vec());
        }
    }

    pub(crate) fn to_vec(&self) -> Vec<TaintTraceStep> {
        self.to_vec_with_room(0)
    }

    /// The steps from the first to the last, in a vector with room for `more`.
    pub(crate) fn to_vec_with_room(&self, more: usize) -> Vec<TaintTraceStep> {
        let mut steps = Vec::with_capacity(self.len() + more);
        steps.extend(self.backwards().map(|node| node.step.clone()));
        steps.reverse();
        steps
    }
}

impl Eq for Trace {}

impl PartialEq for Trace {
    /// Compares only the steps the two do not share, one by one: as for [`Drop`], a long list
    /// must not overflow the stack.
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        for (a, b) in self.backwards().zip(other.backwards()) {
            if Arc::ptr_eq(a, b) {
                break;
            }
            if a.step != b.step {
                return false;
            }
        }
        true
    }
}

impl Drop for Trace {
    /// Frees the steps no other trace shares one by one: the hop limit is the user's choice, and
    /// dropping a long list step within step would overflow the stack.
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(mut node) = next.and_then(Arc::into_inner) {
            next = node.before.0.take();
        }
    }
}

/// What a step reads like, wherever its file comes in the numbering.
fn step_text(step: &TaintTraceStep) -> (TraceStepKind, octo_core::ByteSpan, &str) {
    (step.kind, step.span, &step.message)
}

/// Shorter first. Among traces of one length, file ids decide only between steps that read the
/// same: watch numbers a file by when it first saw it, and its traces must match a cold scan's.
pub(crate) fn is_better_trace(candidate: &[TaintTraceStep], existing: &[TaintTraceStep]) -> bool {
    candidate
        .len()
        .cmp(&existing.len())
        .then_with(|| {
            let text = candidate.iter().map(step_text);
            text.cmp(existing.iter().map(step_text))
        })
        .then_with(|| candidate.cmp(existing))
        .is_lt()
}

/// Adds `step` to `trace`, unless it repeats the last one or the trace has no room for it. The
/// latter sets `truncated`.
pub(crate) fn push_trace_step(
    trace: &mut Vec<TaintTraceStep>,
    step: &TaintTraceStep,
    max_hops: usize,
    truncated: &mut bool,
) {
    if takes_step(trace.last(), trace.len(), step, max_hops, truncated) {
        trace.push(step.clone());
    }
}

fn takes_step(
    last: Option<&TaintTraceStep>,
    len: usize,
    step: &TaintTraceStep,
    max_hops: usize,
    truncated: &mut bool,
) -> bool {
    if last.is_some_and(|l| (l.kind, l.file, l.span) == (step.kind, step.file, step.span)) {
        return false;
    }
    // Reserve one slot for the eventual sink step when adding non-sink hops.
    let limit = if step.kind == TraceStepKind::Sink || max_hops == 0 {
        max_hops
    } else {
        (max_hops - 1).max(1)
    };
    let fits = len < limit;
    *truncated |= !fits;
    fits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::held;
    use octo_core::{ByteSpan, FileId};

    fn step(at: u32, file: u32) -> TaintTraceStep {
        TaintTraceStep {
            kind: TraceStepKind::Propagation,
            file: FileId(file),
            span: ByteSpan::new(at, at + 1),
            message: String::new(),
        }
    }

    /// The solver compares shared traces, and the summaries lists of steps. They must agree, or
    /// the trace shown would depend on which of the two met it.
    #[test]
    fn shared_traces_compare_like_lists_of_steps() {
        let mut lists: Vec<Vec<TaintTraceStep>> = Vec::new();
        for a in 0..3 {
            lists.push(vec![step(a, 0)]);
            for b in 0..3 {
                for (file_a, file_b) in [(0, 0), (0, 1), (1, 0)] {
                    lists.push(vec![step(a, file_a), step(b, file_b)]);
                }
            }
        }
        let start = Trace::new(step(9, 0));
        let mut truncated = false;
        let traces: Vec<Trace> = lists
            .iter()
            .map(|list| {
                list.iter()
                    .fold(start.clone(), |t, s| t.with_step(s, 32, &mut truncated))
            })
            .collect();
        for a in &traces {
            assert!(!a.is_better_than(&a.clone()));
            for b in &traces {
                assert_eq!(
                    a.is_better_than(b),
                    is_better_trace(&a.to_vec(), &b.to_vec()),
                    "{a:?} {b:?}"
                );
            }
        }
        assert!(!truncated);
    }

    /// The winner shares its steps with neither `a` nor its equal, so what is held does not tell
    /// which of them came first.
    #[test]
    fn the_better_of_two_equal_traces_weighs_the_same_in_any_order() {
        let long = || Trace::from_steps(vec![step(1, 0), step(2, 0)]);
        let (a, equal, worse) = (long(), long(), Trace::from_steps(vec![step(3, 0); 2]));
        let before = held::total();
        for order in [[&a, &equal, &a], [&a, &a, &equal], [&equal, &worse, &a]] {
            let mut best = worse.clone();
            order.iter().for_each(|&other| best.take_better(other));
            assert!(best == a);
            assert_eq!(held::total(), before + 2 * NODE);
        }
    }

    #[test]
    fn a_very_long_trace_is_compared_and_dropped_without_recursion() {
        let steps = (0..200_000).map(|at| step(at, 0)).collect();
        let long = Trace::from_steps(steps);
        let shared = long.clone();
        let equal = Trace::from_steps(long.to_vec());
        assert!(equal == shared);
        drop(long);
        assert_eq!(shared.to_vec().len(), 200_000);
    }
}
