//! Counts what the solve of one function holds, so that it can end before it needs too much memory.
//!
//! What counts are the entries: the values in the states of the blocks, their fields and origins, the
//! steps of the traces, and the flows that were found. Each has a fixed weight, about the bytes that
//! it takes. So the count follows from what the solve knows. The bytes in use would not do: how full
//! a map is depends on the hashes and the order of its keys, and with them on the numbers of the
//! files. A function would end elsewhere, with other findings, once there is an unrelated file, and
//! in watch.

use rustc_hash::FxHashMap;
use std::cell::Cell;
use std::hash::Hash;
use std::ops::Deref;

/// A value in the state of a block, without its fields and origins.
pub(crate) const VALUE: usize = 512;
/// A field of a value, without what it holds.
const FIELD: usize = 200;
/// An origin in a value, without its trace.
const ORIGIN: usize = 56;
/// A step of a trace. Traces that share it count it once.
pub(crate) const NODE: usize = 72;
/// A finding, or a way from a parameter to a sink, without its trace.
const FLOW: usize = 160;
/// A step in the trace of a flow.
const STEP: usize = 40;

/// The weight of a flow with a trace of this length.
pub(crate) fn flow(steps: usize) -> usize {
    STEP.saturating_mul(steps).saturating_add(FLOW)
}

thread_local! {
    static TOTAL: Cell<usize> = const { Cell::new(0) };
}

/// The weight of all that this thread holds. One thread solves a function from start to end.
pub(crate) fn total() -> usize {
    TOTAL.get()
}

/// A weight that counts for as long as this exists. A copy counts too.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Held(usize);

impl Held {
    pub(crate) fn new(weight: usize) -> Self {
        let mut held = Self::default();
        held.replace((0, weight));
        held
    }

    /// Something of the weight `old` in this becomes something of the weight `new`.
    pub(crate) fn replace(&mut self, (old, new): (usize, usize)) {
        self.0 = self.0 - old + new;
        TOTAL.set(TOTAL.get() - old + new);
    }
}

impl Clone for Held {
    fn clone(&self) -> Self {
        Self::new(self.0)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.replace((self.0, 0));
    }
}

pub(crate) type Origins<K, V> = Counted<K, V, ORIGIN>;
pub(crate) type Fields<K, V> = Counted<K, V, FIELD>;

/// A map of which each entry counts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Counted<K: Eq + Hash, V, const WEIGHT: usize> {
    map: FxHashMap<K, V>,
    held: Held,
}

impl<K: Eq + Hash, V, const WEIGHT: usize> Counted<K, V, WEIGHT> {
    pub(crate) fn new(map: FxHashMap<K, V>) -> Self {
        let held = Held::new(map.len() * WEIGHT);
        Self { map, held }
    }

    pub(crate) fn change<R>(&mut self, change: impl FnOnce(&mut FxHashMap<K, V>) -> R) -> R {
        let before = self.map.len();
        let result = change(&mut self.map);
        self.held
            .replace((before * WEIGHT, self.map.len() * WEIGHT));
        result
    }

    pub(crate) fn into_map(self) -> FxHashMap<K, V> {
        self.map
    }
}

impl<K: Eq + Hash, V, const WEIGHT: usize> FromIterator<(K, V)> for Counted<K, V, WEIGHT> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
        Self::new(entries.into_iter().collect())
    }
}

impl<K: Eq + Hash, V, const WEIGHT: usize> Default for Counted<K, V, WEIGHT> {
    fn default() -> Self {
        Self::new(FxHashMap::default())
    }
}

impl<K: Eq + Hash, V, const WEIGHT: usize> Deref for Counted<K, V, WEIGHT> {
    type Target = FxHashMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_what_is_there() {
        let mut origins = Origins::new(FxHashMap::from_iter([(1, 'a'), (2, 'b')]));
        let copy = origins.clone();
        assert_eq!(total(), 4 * ORIGIN);
        origins.change(|map| map.retain(|&origin, _| origin == 1));
        assert_eq!(total(), 3 * ORIGIN);
        drop(copy);
        let mut held = Held::new(VALUE);
        held.replace((0, flow(2)));
        assert_eq!(total(), ORIGIN + VALUE + flow(2));
        drop((origins, held));
        assert_eq!(total(), 0);
    }
}
