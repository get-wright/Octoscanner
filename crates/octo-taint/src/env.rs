//! The state of a function between two instructions: which variables are tainted, and how.
//!
//! There is one for every block, and a block differs from the one before in a few variables. So
//! copies of an [`Env`] share what has not changed since: a long function would need memory for
//! all its variables in all its blocks otherwise. Shared by the solver and the lost-taint pass.

use crate::held::{Held, VALUE};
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

/// What a variable holds. The default tells nothing about it.
pub(crate) trait Value: Clone + Default + Eq {
    /// Whether it has no taint. It may still tell something, see [`Env`].
    fn is_clean(&self) -> bool;
    /// How many levels of parts it has.
    fn depth(&self) -> usize;
}

/// What every variable holds. One of which nothing is known has no entry: its value is the default,
/// and an entry never holds the default. A variable can be clean and still have an entry. After
/// `x.f = "k"` it tells that `x.f` is clean, whatever is stored in `x` later.
#[derive(Clone, Default)]
pub(crate) struct Env<V>(HashTrieMap<VarBase, Rc<Entry<V>>, RcK, FxBuildHasher>);

type Entry<V> = (V, Held);

fn entry<V>(value: V) -> Rc<Entry<V>> {
    Rc::new((value, Held::new(VALUE)))
}

impl<V: Value> Env<V> {
    pub(crate) fn get(&self, var: VarBase) -> Option<&V> {
        self.0.get(&var).map(|entry| &entry.0)
    }

    /// What `var` holds, which is the default if it has no entry.
    pub(crate) fn value(&self, var: VarBase) -> V {
        self.get(var).cloned().unwrap_or_default()
    }

    pub(crate) fn set(&mut self, var: VarBase, value: V) {
        if value != V::default() {
            self.0.insert_mut(var, entry(value));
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
        } else if let Some(entry) = self.0.get_mut(&var) {
            let value = &mut Rc::make_mut(entry).0;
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

    /// Joins the state that comes from another block into this one. `join` gets the value here,
    /// or the default if there is none, and the tainted one that comes in. It returns both joined,
    /// cut to `max_depth` levels of parts. A clean value that comes in changes nothing.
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
        // What is deeper has to go through `join` to be cut, also if the value here is the same or
        // there is none.
        let fits = |value: &V| value.depth() <= max_depth;
        let is_incoming_larger = incoming.0.size() >= self.0.size();
        let larger = if is_incoming_larger { incoming } else { &*self };
        let mut joined = larger.clone();
        let mut changed = Change::None;
        let nothing = V::default();
        let mut in_both = 0;
        for (&var, added) in &incoming.0 {
            let known = self.0.get(&var);
            in_both += usize::from(known.is_some());
            let both = match known {
                // Quick for a value that both states share.
                Some(known) if known == added && fits(&added.0) => continue,
                known if added.0.is_clean() => known.cloned(),
                None if fits(&added.0) => {
                    changed = Change::Taint;
                    Some(Rc::clone(added))
                }
                known => {
                    let (both, change) = join(known.map_or(&nothing, |known| &known.0), &added.0);
                    changed |= change;
                    Some(entry(both))
                }
            };
            let in_joined = if is_incoming_larger {
                Some(added)
            } else {
                known
            };
            if both.as_ref() != in_joined {
                match both {
                    Some(both) => joined.0.insert_mut(var, both),
                    None => _ = joined.0.remove_mut(&var),
                }
            }
        }
        // Skipped when the incoming state has every variable, as it mostly does in a loop.
        if is_incoming_larger && in_both < self.0.size() {
            for (&var, known) in &self.0 {
                if !incoming.0.contains_key(&var) {
                    joined.0.insert_mut(var, Rc::clone(known));
                }
            }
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
        let mut values: Vec<_> = env.0.iter().map(|(&var, entry)| (var, entry.0)).collect();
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
    fn a_variable_of_which_nothing_is_known_has_no_entry() {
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

    /// Each number is a level of parts. 0 is no taint.
    impl Value for Vec<u8> {
        fn is_clean(&self) -> bool {
            self.iter().all(|&taint| taint == 0)
        }

        fn depth(&self) -> usize {
            self.len()
        }
    }

    #[test]
    fn a_join_cuts_a_value_that_is_too_deep() {
        // With the same value here and with none. Both states may be the larger one.
        for (is_known, others) in [(true, 0), (true, 2), (false, 0), (false, 2)] {
            let mut incoming = Env::default();
            incoming.set(var(0), vec![1, 1, 1]);
            let mut here = if is_known {
                incoming.clone()
            } else {
                Env::default()
            };
            for other in 1..=others {
                here.set(var(other), vec![1]);
            }
            let changed = here.join(&incoming, 2, |known, added| {
                let both = added[..2].to_vec();
                let change = Change::taint_if(both.iter().sum::<u8>() > known.iter().sum());
                (both, change)
            });
            assert_eq!(here.value(var(0)), [1, 1]);
            assert_eq!(changed, Change::taint_if(!is_known));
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
