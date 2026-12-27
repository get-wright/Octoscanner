//! Counts what the solve of one function holds, so that it can end before it needs too much memory.
//!
//! What counts are the entries: the values in the states of the blocks, the origins in them, and
//! the flows that were found. Each has a fixed weight, about the bytes that it takes. So the count
//! follows from what the solve knows. The bytes in use would not do: how full a map is depends on
//! the hashes and the order of its keys, and with them on the numbers of the files. A function would
//! end elsewhere, with other findings, once there is an unrelated file, and in watch.

use rustc_hash::FxHashMap;
use std::cell::Cell;
use std::hash::Hash;
use std::ops::Deref;

/// A value in the state of a block, without its origins.
pub(crate) const VALUE: usize = 512;
/// An origin in a value, with one step of its trace. It shares the others.
const ORIGIN: usize = 128;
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

/// The origins of a value, which count.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Origins<K: Eq + Hash, V> {
    map: FxHashMap<K, V>,
    held: Held,
}

impl<K: Eq + Hash, V> Origins<K, V> {
    pub(crate) fn new(map: FxHashMap<K, V>) -> Self {
        let held = Held::new(map.len() * ORIGIN);
        Self { map, held }
    }

    pub(crate) fn change<R>(&mut self, change: impl FnOnce(&mut FxHashMap<K, V>) -> R) -> R {
        let before = self.map.len();
        let result = change(&mut self.map);
        self.held
            .replace((before * ORIGIN, self.map.len() * ORIGIN));
        result
    }

    pub(crate) fn into_map(self) -> FxHashMap<K, V> {
        self.map
    }
}

impl<K: Eq + Hash, V> Default for Origins<K, V> {
    fn default() -> Self {
        Self::new(FxHashMap::default())
    }
}

impl<K: Eq + Hash, V> Deref for Origins<K, V> {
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
