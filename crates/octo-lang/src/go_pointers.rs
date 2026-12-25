//! What the pointers of a Go function point to, at the place that is being lowered.
//!
//! - A pointer is known to point to a variable after `p := &x`. It stands for the variable.
//! - It possibly points to a variable if that was so on one way to this place, or if other code
//!   got its address. It then has a value of its own, and what is written to it or to the variable
//!   is added to the other.

use octo_core::{AstNodeId, IlNodeId, SymbolId, VarBase};
use std::collections::{BTreeMap, BTreeSet};

/// What a pointer points to after `p := &x`, or after `p := q` where `q` points to `x`.
#[derive(Clone, Copy)]
pub(crate) struct Pointee {
    pub(crate) var: VarBase,
    /// The expression `&x` or `q`. What a rule says about it holds for the pointer.
    pub(crate) address: AstNodeId,
    /// The `x` of `&x`. For a copy, the same as `address`.
    pub(crate) name: AstNodeId,
    /// The statement that assigns the address, if what a rule says about it holds as well.
    pub(crate) assignment: Option<AstNodeId>,
    /// The first instruction after the address was evaluated.
    pub(crate) evaluated: IlNodeId,
    /// The first instruction after the pointer last got a copy of what is in the variable.
    pub(crate) copied: IlNodeId,
}

/// What a value points to.
#[derive(Default)]
pub(crate) struct PointsTo {
    pub(crate) known: Option<Pointee>,
    pub(crate) possible: BTreeSet<VarBase>,
    /// Whether it surely points to something that this function made, as in `&T{}`.
    pub(crate) is_new: bool,
}

impl PointsTo {
    pub(crate) fn vars(&self) -> BTreeSet<VarBase> {
        let known = self.known.map(|pointee| pointee.var);
        self.possible.iter().copied().chain(known).collect()
    }
}

#[derive(Clone, Default)]
pub(crate) struct Pointers {
    known: BTreeMap<SymbolId, Pointee>,
    possible: BTreeMap<SymbolId, BTreeSet<VarBase>>,
    /// Those of `possible` that surely point to one of their variables.
    surely_one: BTreeSet<SymbolId>,
    /// The pointers that were only given something that this function made, as far as it is known,
    /// also if it is not known what.
    new: BTreeSet<SymbolId>,
}

impl Pointers {
    pub(crate) fn get(&self, pointer: SymbolId) -> Option<Pointee> {
        self.known.get(&pointer).copied()
    }

    pub(crate) fn known(&self) -> impl Iterator<Item = SymbolId> {
        self.known.keys().copied()
    }

    /// The pointers of which it is known for sure what they point to, or that it is one of the
    /// variables they may point to.
    pub(crate) fn certain(&self) -> impl Iterator<Item = SymbolId> {
        let others = self.surely_one.iter().chain(&self.new);
        self.known().chain(others.copied())
    }

    fn is_certain(&self, pointer: SymbolId) -> bool {
        self.known.contains_key(&pointer) || self.surely_one.contains(&pointer)
    }

    /// The variable that `var` surely points to.
    pub(crate) fn only_target(&self, var: VarBase) -> Option<VarBase> {
        let VarBase::Local(pointer) = var else {
            return None;
        };
        let targets = self.targets(var);
        let only = targets.first().filter(|_| targets.len() == 1);
        only.copied().filter(|_| self.is_certain(pointer))
    }

    /// Follows that `pointer` may point to something else as well.
    pub(crate) fn set_uncertain(&mut self, pointer: SymbolId) {
        self.surely_one.remove(&pointer);
        self.new.remove(&pointer);
    }

    /// Follows that it is not known for sure to which variable `pointer` points. That is no doubt
    /// that this function made what it points to.
    pub(crate) fn doubt(&mut self, pointer: SymbolId) {
        if self.is_to_own(pointer) {
            self.set_possible(pointer, BTreeSet::new());
            self.set_new(pointer);
        }
    }

    /// The same for a pointer that may have moved unseen, unless it is known where it points.
    pub(crate) fn doubt_unless_known(&mut self, pointer: SymbolId) {
        self.surely_one.remove(&pointer);
    }

    /// Follows that `pointer` was assigned the address of something that this function made.
    pub(crate) fn set_new(&mut self, pointer: SymbolId) {
        self.new.insert(pointer);
    }

    /// Whether `pointer` points to something that this function made, as far as it is known.
    pub(crate) fn is_to_own(&self, pointer: SymbolId) -> bool {
        self.is_certain(pointer) || self.new.contains(&pointer)
    }

    /// Each pointer that possibly points to a variable, with the variable.
    pub(crate) fn possible(&self) -> impl Iterator<Item = (SymbolId, VarBase)> {
        let pairs = self.possible.iter();
        pairs.flat_map(|(&pointer, vars)| vars.iter().map(move |&var| (pointer, var)))
    }

    /// What `var` points to, for sure or possibly.
    pub(crate) fn targets(&self, var: VarBase) -> BTreeSet<VarBase> {
        let VarBase::Local(pointer) = var else {
            return BTreeSet::new();
        };
        let known = self.get(pointer).map(|pointee| pointee.var);
        let possible = self.possible.get(&pointer).into_iter().flatten().copied();
        possible.chain(known).collect()
    }

    /// Follows that `pointer` was assigned something that is not followed.
    pub(crate) fn forget(&mut self, pointer: SymbolId) {
        self.known.remove(&pointer);
        self.possible.remove(&pointer);
        self.set_uncertain(pointer);
    }

    pub(crate) fn set_known(&mut self, pointer: SymbolId, pointee: Pointee) {
        self.forget(pointer);
        self.known.insert(pointer, pointee);
    }

    /// Follows that `pointer` may point to `vars`, to what it pointed to before, or to something
    /// else.
    pub(crate) fn set_possible(&mut self, pointer: SymbolId, vars: BTreeSet<VarBase>) {
        let known = self.known.remove(&pointer).map(|pointee| pointee.var);
        self.set_uncertain(pointer);
        let possible = self.possible.entry(pointer).or_default();
        possible.extend(vars.into_iter().chain(known));
    }

    /// What `var` is known to point to, what that points to, and so on.
    pub(crate) fn pointees(&self, var: VarBase) -> impl Iterator<Item = Pointee> {
        let next = |var| match var {
            VarBase::Local(pointer) => self.get(pointer),
            _ => None,
        };
        // Pointers may point to each other in a circle.
        std::iter::successors(next(var), move |pointee| next(pointee.var)).take(self.known.len())
    }

    /// The same, but it is not known for sure to which variable any pointer points.
    pub(crate) fn doubted(self) -> Self {
        let all = self.certain().collect();
        self.doubted_of(&all)
    }

    /// The same, but it is not known for sure to which variable each of `pointers` points.
    pub(crate) fn doubted_of(mut self, pointers: &BTreeSet<SymbolId>) -> Self {
        for &pointer in pointers {
            self.doubt(pointer);
        }
        self
    }

    /// What holds where a way with `self` and a way with `other` meet. A pointer is still known if
    /// both have it from the same place. It then counts from the earlier copy, so that no write is
    /// missed.
    pub(crate) fn joined(self, other: Self) -> Self {
        let mut agreed = Vec::new();
        for (&pointer, one) in &self.known {
            if let Some(mut same) = other.get(pointer)
                && same.evaluated == one.evaluated
            {
                same.copied = same.copied.min(one.copied);
                agreed.push((pointer, same));
            }
        }
        let surely_one = self
            .certain()
            .filter(|&pointer| self.is_certain(pointer) && other.is_certain(pointer));
        let surely_one = surely_one.collect();
        let new = self.certain().filter(|&pointer| other.is_to_own(pointer));
        let new = new.collect();
        let mut both = self.doubted();
        for (pointer, vars) in other.doubted().possible {
            both.set_possible(pointer, vars);
        }
        both.surely_one = surely_one;
        both.new = new;
        for (pointer, pointee) in agreed {
            both.set_known(pointer, pointee);
        }
        both
    }

    /// What a function literal that uses `captured` starts with. It may run at any time.
    pub(crate) fn for_literal(&self, captured: &BTreeSet<SymbolId>) -> Self {
        let mut pointers = self.clone().doubted();
        pointers
            .possible
            .retain(|pointer, _| captured.contains(pointer));
        pointers
    }

    /// Adds to `vars` what they may point to, what that may point to, and so on.
    pub(crate) fn add_pointees(&self, vars: &mut BTreeSet<SymbolId>) {
        let mut unseen: Vec<SymbolId> = vars.iter().copied().collect();
        while let Some(pointer) = unseen.pop() {
            for var in self.targets(VarBase::Local(pointer)) {
                if let VarBase::Local(var) = var
                    && vars.insert(var)
                {
                    unseen.push(var);
                }
            }
        }
    }
}
