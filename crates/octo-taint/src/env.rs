//! The state of a function between two instructions: which variables are tainted, and how.
//!
//! There is one for every block, and a block differs from the one before in a few variables. So
//! copies of an [`Env`] share what has not changed since: a long function would need memory for
//! all its variables in all its blocks otherwise. Shared by the solver and the lost-taint pass.

use archery::RcK;
use octo_core::VarBase;
use rpds::HashTrieMap;
use rustc_hash::FxBuildHasher;
use std::rc::Rc;

/// What joining one value into another changed, the most important change last.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Change {
    #[default]
    None,
    /// Only the trace of taint that was there before.
    Trace,
    Taint,
}

impl Change {
    pub(crate) fn taint_if(changed: bool) -> Self {
        if changed { Self::Taint } else { Self::None }
    }
}

impl std::ops::BitOrAssign for Change {
    fn bitor_assign(&mut self, other: Self) {
        *self = (*self).max(other);
    }
}

/// What a variable holds. The default is what one without an entry in the state holds.
pub(crate) trait Value: Clone + Default + Eq {
    /// Whether it has no taint. It may still tell something, such as that a field was cleaned.
    fn is_clean(&self) -> bool;
    /// How many levels of parts it has.
    fn depth(&self) -> usize;
}

/// The value of every variable of which something is known. A clean one has no entry as a rule.
#[derive(Clone, Default)]
pub(crate) struct Env<V>(HashTrieMap<VarBase, Rc<V>, RcK, FxBuildHasher>);

impl<V: Value> Env<V> {
    pub(crate) fn get(&self, var: VarBase) -> Option<&V> {
        self.0.get(&var).map(|value| &**value)
    }

    pub(crate) fn set(&mut self, var: VarBase, value: V) {
        if value != V::default() {
            self.0.insert_mut(var, Rc::new(value));
        } else if self.0.contains_key(&var) {
            self.0.remove_mut(&var);
        }
    }

    /// Changes the value of `var` in place.
    pub(crate) fn update(&mut self, var: VarBase, change: impl FnOnce(&mut V)) {
        // Asked first, because `get_mut` copies a part of the map even if it finds nothing.
        if !self.0.contains_key(&var) {
            let mut value = V::default();
            change(&mut value);
            self.set(var, value);
        } else if let Some(value) = self.0.get_mut(&var) {
            let value = Rc::make_mut(value);
            change(value);
            if *value == V::default() {
                self.0.remove_mut(&var);
            }
        }
    }

    /// Forgets the variables that `is_live` rejects.
    pub(crate) fn retain(&mut self, is_live: impl Fn(VarBase) -> bool) {
        let dead: Vec<VarBase> = self.0.keys().copied().filter(|&v| !is_live(v)).collect();
        for var in dead {
            self.0.remove_mut(&var);
        }
    }

    /// Joins the state that comes from another block into this one. `join` gets the value here and
    /// the tainted one that comes in, and returns both joined. A clean one that comes in changes
    /// nothing.
    ///
    /// The result is a copy of the larger state with what only the other has. In a loop that is the
    /// one that comes in, and all blocks share it: if each added the variables to its own state,
    /// each would have a map of its own.
    pub(crate) fn join(
        &mut self,
        incoming: &Self,
        max_depth: usize,
        mut join: impl FnMut(&V, &V) -> (V, Change),
    ) -> Change {
        // A join cuts what is deeper, also if the value here is the same or there is none.
        let fits = |value: &V| value.depth() <= max_depth;
        let mut changed = Change::None;
        let mut joined;
        if incoming.0.size() >= self.0.size() {
            joined = incoming.clone();
            for (&var, known) in &self.0 {
                match incoming.0.get(&var) {
                    // Quick for a value that both states share.
                    Some(added) if added == known && fits(added) => {}
                    Some(added) if !added.is_clean() => {
                        let (both, change) = join(known, added);
                        changed |= change;
                        if both != **added {
                            joined.0.insert_mut(var, Rc::new(both));
                        }
                    }
                    _ => joined.0.insert_mut(var, Rc::clone(known)),
                }
            }
            for (&var, added) in &incoming.0 {
                if (added.is_clean() || !fits(added)) && !self.0.contains_key(&var) {
                    let value = if added.is_clean() {
                        V::default()
                    } else {
                        join(&V::default(), added).0
                    };
                    joined.set(var, value);
                }
            }
        } else {
            joined = self.clone();
            for (&var, added) in &incoming.0 {
                match self.0.get(&var) {
                    _ if added.is_clean() => {}
                    Some(known) if known == added && fits(added) => {}
                    Some(known) => {
                        let (both, change) = join(known, added);
                        changed |= change;
                        if both != **known {
                            joined.0.insert_mut(var, Rc::new(both));
                        }
                    }
                    None if fits(added) => joined.0.insert_mut(var, Rc::clone(added)),
                    None => joined.set(var, join(&V::default(), added).0),
                }
            }
        }
        if joined.0.size() > self.0.size() {
            changed = Change::Taint;
        }
        *self = joined;
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use octo_core::SymbolId;

    /// Has no taint, but tells something.
    const CLEANED: u8 = 128;

    impl Value for u8 {
        fn is_clean(&self) -> bool {
            matches!(*self, 0 | CLEANED)
        }

        fn depth(&self) -> usize {
            0
        }
    }

    fn var(symbol: u32) -> VarBase {
        VarBase::Local(SymbolId(symbol))
    }

    fn env(values: &[(u32, u8)]) -> Env<u8> {
        let mut env = Env::default();
        for &(symbol, value) in values {
            env.set(var(symbol), value);
        }
        env
    }

    fn values(env: &Env<u8>) -> Vec<(VarBase, u8)> {
        let mut values: Vec<_> = env.0.iter().map(|(&var, value)| (var, **value)).collect();
        values.sort_unstable();
        values
    }

    fn join(here: &mut Env<u8>, incoming: &Env<u8>) -> Change {
        here.join(incoming, 0, |known, added| {
            assert!(!added.is_clean());
            (known | added, Change::taint_if(added & !known != 0))
        })
    }

    #[test]
    fn a_clean_variable_has_no_entry() {
        let mut env = env(&[(0, 0), (1, 1), (2, 2)]);
        env.set(var(1), 0);
        env.update(var(2), |value| *value = 0);
        env.update(var(3), |_| {});
        assert!(env.0.is_empty());
        env.update(var(3), |value| *value = 3);
        assert_eq!(env.get(var(3)), Some(&3));
    }

    #[test]
    fn a_copy_does_not_change_with_the_original() {
        let mut original = env(&[(0, 1), (1, 1)]);
        let copy = original.clone();
        original.update(var(0), |value| *value = 2);
        original.retain(|base| base == var(0));
        assert_eq!(values(&original), [(var(0), 2)]);
        assert_eq!(values(&copy), [(var(0), 1), (var(1), 1)]);
    }

    #[test]
    fn a_join_has_what_either_side_has() {
        let mut here = env(&[(0, 1), (1, 1), (2, 3)]);
        assert_eq!(
            join(&mut here, &env(&[(1, 2), (2, 1), (3, 4)])),
            Change::Taint
        );
        let all = [(var(0), 1), (var(1), 3), (var(2), 3), (var(3), 4)];
        assert_eq!(values(&here), all);
        // Both states may be the larger one.
        for incoming in [&[(2, 1)][..], &[(0, 1), (1, 1), (2, 1), (3, 4)]] {
            assert_eq!(join(&mut here, &env(incoming)), Change::None);
            assert_eq!(values(&here), all);
        }
    }

    #[test]
    fn a_clean_value_that_comes_in_changes_nothing() {
        for incoming in [&[(0, CLEANED)][..], &[(0, CLEANED), (1, CLEANED), (2, 4)]] {
            let mut here = env(&[(0, 1), (3, CLEANED)]);
            let changed = join(&mut here, &env(incoming));
            assert_eq!(changed, Change::taint_if(incoming.len() > 1));
            assert_eq!(here.get(var(0)), Some(&1));
            assert_eq!(here.get(var(1)), None);
            assert_eq!(here.get(var(3)), Some(&CLEANED));
        }
    }

    #[test]
    fn a_join_shares_the_state_that_comes_in() {
        let mut here = env(&[(0, 1)]);
        let incoming = env(&[(0, 1), (1, 1), (2, 1)]);
        join(&mut here, &incoming);
        assert!(here.0.ptr_eq(&incoming.0));
    }
}
