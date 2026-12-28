//! What the names in a file mean according to its imports.

use crate::ids::AstNodeId;
use rustc_hash::FxHashMap;

/// A dotted name inside an [`ImportedNames`] table: its last part and the name before it.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NameId(u32);

/// One name a node stands for.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NameUse {
    pub name: NameId,
    /// See [`FullName::certain`].
    pub certain: bool,
    /// See [`FullName::or_own`].
    pub or_own: bool,
    /// See [`FullName::passed_on`].
    pub passed_on: bool,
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
    /// What has this name took it from elsewhere, and there it has another of the names.
    pub passed_on: bool,
}

impl FullName {
    /// A name that is surely meant.
    pub fn sure(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            certain: true,
            or_own: false,
            passed_on: false,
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
    uses: Vec<(AstNodeId, NameUse)>,
    /// The names an import statement binds to what they may be already. Sorted.
    repeated: Vec<AstNodeId>,
    /// The names that can only be a module. Sorted.
    modules: Vec<AstNodeId>,
    /// The names that one import binds, and nothing else may. Sorted.
    sure: Vec<AstNodeId>,
}

/// Collects the entries of an [`ImportedNames`].
#[derive(Debug, Default)]
pub struct ImportedNamesBuilder(ImportedNames);

impl ImportedNamesBuilder {
    pub fn intern(&mut self, name: &FullName) -> NameUse {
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
        NameUse {
            name: id.expect("splitting gives at least one part"),
            certain: name.certain,
            or_own: name.or_own,
            passed_on: name.passed_on,
        }
    }

    /// Records that `node` may be `name`.
    pub fn insert(&mut self, node: AstNodeId, name: NameUse) {
        self.0.uses.push((node, name));
    }

    /// Records that the import at `node` binds a name to what it may be already.
    pub fn insert_repeated(&mut self, node: AstNodeId) {
        self.0.repeated.push(node);
    }

    /// Records that `node` can only be a module.
    pub fn insert_module(&mut self, node: AstNodeId) {
        self.0.modules.push(node);
    }

    /// Records that one import binds `node`, and nothing else may.
    pub fn insert_sure(&mut self, node: AstNodeId) {
        self.0.sure.push(node);
    }

    pub fn finish(self) -> ImportedNames {
        let mut table = self.0;
        table.repeated.sort_unstable();
        table.repeated.dedup();
        table.repeated.shrink_to_fit();
        table.modules.sort_unstable();
        table.modules.dedup();
        table.modules.shrink_to_fit();
        table.sure.sort_unstable();
        table.sure.dedup();
        table.sure.shrink_to_fit();
        table.uses.sort_unstable();
        table.uses.dedup();
        table.uses.shrink_to_fit();
        table
    }
}

impl ImportedNames {
    /// Whether `node` has a name.
    pub fn has(&self, node: AstNodeId) -> bool {
        self.uses.binary_search_by_key(&node, |&(at, _)| at).is_ok()
    }

    /// Whether the import at `node` binds a name to what it may be already.
    pub fn is_repeated(&self, node: AstNodeId) -> bool {
        self.repeated.binary_search(&node).is_ok()
    }

    /// Whether `node` is a name that can only be a module: `a` after `import a` if nothing else
    /// binds it.
    pub fn is_module(&self, node: AstNodeId) -> bool {
        self.modules.binary_search(&node).is_ok()
    }

    /// Whether one import binds the name at `node`, and nothing else may.
    pub fn is_sure(&self, node: AstNodeId) -> bool {
        self.sure.binary_search(&node).is_ok()
    }

    /// The names of `node`.
    pub fn of(&self, node: AstNodeId) -> impl Iterator<Item = NameUse> + Clone + '_ {
        let uses = &self.uses[self.uses.partition_point(|(at, _)| *at < node)..];
        let uses = uses.iter().take_while(move |(at, _)| *at == node);
        uses.map(|&(_, found)| found)
    }

    /// The whole name, with dots.
    pub fn text(&self, name: NameId) -> String {
        let last = self.last_part(name);
        match self.parent(name) {
            Some(parent) => [&self.text(parent), ".", last].concat(),
            None => last.to_string(),
        }
    }

    /// The last part of a name.
    pub fn last_part(&self, name: NameId) -> &str {
        &self.names[name.0 as usize].1
    }

    /// The name without its last part.
    pub fn parent(&self, name: NameId) -> Option<NameId> {
        self.names[name.0 as usize].0
    }

    /// The name that is written like this, if the table has it.
    pub fn find(&self, text: &str) -> Option<NameId> {
        let mut parts = text.split('.');
        parts.try_fold(None, |name, part| Some(Some(self.child(name, part)?)))?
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
