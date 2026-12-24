//! What the pointers of a Go function point to, while one block of it is lowered.

use octo_core::{AstNodeId, SymbolId, VarBase};
use std::collections::BTreeMap;

/// What a pointer points to after `p := &x`.
#[derive(Clone, Copy)]
pub(crate) struct Pointee {
    pub(crate) var: VarBase,
    /// The statement `p := &x`. What a rule says about it, or about `&x`, holds for the pointer.
    pub(crate) assignment: AstNodeId,
    /// The expression `&x`.
    pub(crate) address: AstNodeId,
    /// Whether something may have been written to `var` since. A sanitizer that matches the address
    /// then no longer holds. [`Pointers::is_changed`] also looks at what `var` itself points to.
    pub(crate) is_written: bool,
}

#[derive(Default)]
pub(crate) struct Pointers {
    /// All that is done through one of these is done to the variable.
    known: BTreeMap<SymbolId, Pointee>,
    /// Pointers whose address other code has. They may still point to the variable, or not.
    possible: BTreeMap<SymbolId, VarBase>,
}

impl Pointers {
    pub(crate) fn get(&self, pointer: SymbolId) -> Option<Pointee> {
        self.known.get(&pointer).copied()
    }

    pub(crate) fn known(&self) -> impl Iterator<Item = (SymbolId, Pointee)> {
        self.known
            .iter()
            .map(|(&pointer, &pointee)| (pointer, pointee))
    }

    /// Follows that `pointer` was assigned, with `pointee` if it is known what it points to.
    pub(crate) fn assign(&mut self, pointer: SymbolId, pointee: Option<Pointee>) {
        self.known.remove(&pointer);
        self.possible.remove(&pointer);
        self.known.extend(pointee.map(|pointee| (pointer, pointee)));
    }

    /// Follows that other code can assign `pointer`. Gives what it points to so far.
    pub(crate) fn hand_out(&mut self, pointer: SymbolId) -> Option<Pointee> {
        let pointee = self.known.remove(&pointer)?;
        self.possible.insert(pointer, pointee.var);
        Some(pointee)
    }

    pub(crate) fn clear(&mut self) {
        self.known.clear();
        self.possible.clear();
    }

    /// Each pointer that may still point to a variable, with the variable.
    pub(crate) fn possible(&self) -> impl Iterator<Item = (SymbolId, VarBase)> {
        self.possible.iter().map(|(&pointer, &var)| (pointer, var))
    }

    /// What else to write when something is written to `var`: the pointers that may still point to
    /// it, and the variable that it may still point to.
    pub(crate) fn other_names(&self, var: VarBase) -> Vec<VarBase> {
        let others = self.possible().filter_map(|(pointer, pointee)| {
            let pointer = VarBase::Local(pointer);
            match var {
                _ if var == pointer => Some(pointee),
                _ if var == pointee => Some(pointer),
                _ => None,
            }
        });
        others.collect()
    }

    /// `var`, what it points to, what that points to, and so on.
    pub(crate) fn chain(&self, var: VarBase) -> impl Iterator<Item = VarBase> {
        let next = |var: &VarBase| match var {
            VarBase::Local(pointer) => self.get(*pointer).map(|pointee| pointee.var),
            _ => None,
        };
        // Pointers may point to each other in a circle.
        std::iter::successors(Some(var), next).take(self.known.len() + 1)
    }

    /// Whether `pointer` may lead to something else than when it was assigned.
    pub(crate) fn is_changed(&self, pointer: SymbolId) -> bool {
        self.chain(VarBase::Local(pointer)).any(|var| match var {
            VarBase::Local(pointer) => self.get(pointer).is_some_and(|p| p.is_written),
            _ => false,
        })
    }

    /// Follows that something may have been written to what `pointers` point to.
    pub(crate) fn mark_written<'a>(&mut self, pointers: impl Iterator<Item = &'a SymbolId>) {
        for pointer in pointers {
            if let Some(pointee) = self.known.get_mut(pointer) {
                pointee.is_written = true;
            }
        }
    }
}
