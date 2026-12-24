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
    /// Whether the variable may have been written to since. The address was clean if a sanitizer
    /// matches it, but what is there now may not be.
    pub(crate) is_changed: bool,
}

#[derive(Default)]
pub(crate) struct Pointers {
    /// All that is done through one of these is done to the variable.
    known: BTreeMap<SymbolId, Pointee>,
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
        self.known.extend(pointee.map(|pointee| (pointer, pointee)));
    }

    pub(crate) fn clear(&mut self) {
        self.known.clear();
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

    /// Follows that something may have been written to the variables that `is_written` tells.
    pub(crate) fn note_write(&mut self, is_written: impl Fn(VarBase) -> bool) {
        let changed: Vec<SymbolId> = self
            .known()
            .filter(|(_, pointee)| self.chain(pointee.var).any(&is_written))
            .map(|(pointer, _)| pointer)
            .collect();
        for pointer in changed {
            self.known
                .entry(pointer)
                .and_modify(|p| p.is_changed = true);
        }
    }
}
