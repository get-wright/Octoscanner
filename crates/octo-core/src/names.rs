//! What the names in a file mean according to its imports.

use crate::ids::AstNodeId;
use rustc_hash::FxHashMap;

/// A dotted name inside an [`ImportedNames`] table: its last part and the name before it.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NameId(u32);

/// One name a node stands for.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NameUse {
    node: AstNodeId,
    pub name: NameId,
    /// See [`FullName::certain`].
    pub certain: bool,
}

/// A dotted name that something imported may be.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FullName {
    pub text: String,
    /// False when the name may just as well come from somewhere else, as after
    /// `from a import *`, where `f` is `a.f` only if `a` has an `f`.
    pub certain: bool,
}

/// Side table of an AST: for each node that stands for something imported, the full names of
/// what it may be. After `from subprocess import run`, a use of `run` is `subprocess.run`.
///
/// A node can have several names, when an import depends on a branch or a module passes on what
/// it imported itself. A node without an entry means what is written.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImportedNames {
    /// Every name and every prefix of one, once.
    names: Vec<(Option<NameId>, Box<str>)>,
    /// The same names by the name before them and their last part.
    index: FxHashMap<Option<NameId>, FxHashMap<Box<str>, NameId>>,
    /// Sorted by node, once [`Self::finish`] has run.
    uses: Vec<NameUse>,
    /// A bit for each node that has a name, as matching asks this of most nodes.
    named: Vec<u64>,
}

impl ImportedNames {
    /// Records that `node` may be `name`, a dotted name.
    pub fn insert(&mut self, node: AstNodeId, name: &FullName) {
        let mut id = None;
        for part in name.text.split('.') {
            let next = self.child(id, part).unwrap_or_else(|| {
                let next = NameId(self.names.len() as u32);
                self.names.push((id, part.into()));
                self.index.entry(id).or_default().insert(part.into(), next);
                next
            });
            id = Some(next);
        }
        let certain = name.certain;
        self.uses.extend(id.map(|name| NameUse {
            node,
            name,
            certain,
        }));
    }

    /// Puts the uses in order. Lookups before this miss entries.
    pub fn finish(&mut self) {
        self.uses.sort_unstable();
        self.uses.dedup();
        let nodes = self.uses.last().map_or(0, |last| last.node.0 as usize + 1);
        self.named = vec![0; nodes.div_ceil(64)];
        for found in &self.uses {
            self.named[found.node.0 as usize / 64] |= 1 << (found.node.0 % 64);
        }
    }

    /// Whether `node` has a name.
    pub fn has(&self, node: AstNodeId) -> bool {
        self.named
            .get(node.0 as usize / 64)
            .is_some_and(|bits| bits & (1 << (node.0 % 64)) != 0)
    }

    /// The names of `node`.
    pub fn of(&self, node: AstNodeId) -> impl Iterator<Item = NameUse> + Clone + '_ {
        let uses = match self.has(node) {
            true => &self.uses[self.uses.partition_point(|found| found.node < node)..],
            false => &[],
        };
        uses.iter()
            .take_while(move |found| found.node == node)
            .copied()
    }

    /// The last part of a name.
    pub fn last_part(&self, name: NameId) -> &str {
        &self.names[name.0 as usize].1
    }

    /// The name without its last part.
    pub fn parent(&self, name: NameId) -> Option<NameId> {
        self.names[name.0 as usize].0
    }

    /// `parent.part`, if the table has it.
    pub fn child(&self, parent: Option<NameId>, part: &str) -> Option<NameId> {
        self.index.get(&parent)?.get(part).copied()
    }

    /// Every part of every name, for prefilters.
    pub fn parts(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(|(_, part)| part.as_ref())
    }

    pub fn is_empty(&self) -> bool {
        self.uses.is_empty()
    }
}
