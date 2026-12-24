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
    /// See [`FullName::or_own`].
    pub or_own: bool,
}

/// A dotted name that something imported may be.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FullName {
    pub text: String,
    /// False when the name may just as well come from somewhere else, as after
    /// `from a import *`, where `f` is `a.f` only if `a` has an `f`.
    pub certain: bool,
    /// The identifier may be the project's own instead, as when only one branch imports it and
    /// the other defines it.
    pub or_own: bool,
}

impl FullName {
    /// A name that is surely meant.
    pub fn sure(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            certain: true,
            or_own: false,
        }
    }

    /// One that may just as well come from somewhere else.
    pub fn guess(text: impl Into<String>) -> Self {
        Self {
            certain: false,
            ..Self::sure(text)
        }
    }
}

/// What one name in a file means by the file alone, and with what the project's other files say.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NameChange {
    pub alone: Vec<FullName>,
    pub in_project: Vec<FullName>,
}

/// How the names of one file change once the project's other files are known.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NameChanges {
    pub names: Vec<NameChange>,
    /// The names that stay as they are, with how many attributes they end in, and the modules in
    /// import statements. They matter where names of the file are compared with each other. Only
    /// recorded for Python.
    pub others: Vec<(NameChange, usize)>,
    /// Attributes read from anything but a name, as in `f(x).attribute`.
    pub attributes: Vec<Box<str>>,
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
    /// Sorted by node.
    uses: Vec<NameUse>,
    /// The modules written in import statements, sorted by node.
    in_imports: Vec<NameUse>,
    /// A bit for each node that has a name, as matching asks this of most nodes.
    named: Vec<u64>,
}

/// Collects the entries of an [`ImportedNames`].
#[derive(Debug, Default)]
pub struct ImportedNamesBuilder(ImportedNames);

/// A [`FullName`] in the table that is being built.
#[derive(Copy, Clone, Debug)]
pub struct InternedName {
    name: NameId,
    certain: bool,
    or_own: bool,
}

impl InternedName {
    fn at(self, node: AstNodeId) -> NameUse {
        NameUse {
            node,
            name: self.name,
            certain: self.certain,
            or_own: self.or_own,
        }
    }
}

impl ImportedNamesBuilder {
    pub fn intern(&mut self, name: &FullName) -> InternedName {
        let table = &mut self.0;
        let mut id = None;
        for part in name.text.split('.') {
            let next = table.child(id, part).unwrap_or_else(|| {
                let next = NameId(table.names.len() as u32);
                table.names.push((id, part.into()));
                table.index.entry(id).or_default().insert(part.into(), next);
                next
            });
            id = Some(next);
        }
        InternedName {
            name: id.expect("splitting gives at least one part"),
            certain: name.certain,
            or_own: name.or_own,
        }
    }

    /// Records that `node` may be `name`.
    pub fn insert(&mut self, node: AstNodeId, name: InternedName) {
        self.0.uses.push(name.at(node));
    }

    /// Records that `node`, inside an import statement, names a module.
    pub fn insert_in_import(&mut self, node: AstNodeId, name: InternedName) {
        self.0.in_imports.push(name.at(node));
    }

    pub fn finish(self) -> ImportedNames {
        let mut table = self.0;
        for uses in [&mut table.uses, &mut table.in_imports] {
            uses.sort_unstable();
            uses.dedup();
            uses.shrink_to_fit();
        }
        let nodes = table.uses.last().map_or(0, |last| last.node.0 as usize + 1);
        table.named = vec![0; nodes.div_ceil(64)];
        for found in &table.uses {
            table.named[found.node.0 as usize / 64] |= 1 << (found.node.0 % 64);
        }
        table
    }
}

impl ImportedNames {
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

    /// The module that `node` names in an import statement.
    pub fn in_import(&self, node: AstNodeId) -> impl Iterator<Item = NameUse> + '_ {
        let first = self.in_imports.partition_point(|found| found.node < node);
        let found = self.in_imports[first..].iter();
        found.take_while(move |found| found.node == node).copied()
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
        self.uses.is_empty() && self.in_imports.is_empty()
    }
}
