//! Finds the scanned file that a Python module name means in the file that imports it.
//!
//! One repository often holds several programs, each with its own `utils.py`. Python looks next
//! to the program and in the folders of its path, so the answer depends on who asks.

use crate::python_index::path_to_module_name;
use octo_core::{FileId, OwnPackages};
use rustc_hash::FxHashMap;
use std::cmp::Reverse;
use std::sync::Arc;

/// A folder that Python code is imported from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PythonRoot {
    /// Relative to the scanned folder; empty for that folder itself.
    pub(crate) dir: String,
    pub(crate) kind: RootKind,
}

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum RootKind {
    /// Named with `--python-root`.
    Explicit,
    /// The scanned folder, or one with a `pyproject.toml` or `setup.py` or its `src`.
    Project,
    /// A folder that is no package. Whether files elsewhere import from it is a guess.
    Folder,
    /// A folder that only the programs in it import from.
    Own,
}

/// A module or package.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PythonModule {
    name: String,
    root: usize,
    /// `None` for a folder without an `__init__.py`, which is a package with nothing in it but
    /// its modules.
    pub(crate) file: Option<FileId>,
}

/// Where a file is in its project.
#[derive(Clone, Debug)]
pub(crate) struct ModulePlace {
    /// The dotted name; empty for the `__init__.py` of a root.
    pub(crate) name: String,
    pub(crate) is_package: bool,
    root: Option<usize>,
    dir: String,
}

#[derive(Copy, Clone, Debug)]
struct Entry {
    root: usize,
    file: Option<FileId>,
    is_package: bool,
}

/// The modules of a project by the names they have under each root.
#[derive(Clone, Debug, Default)]
pub(crate) struct PythonModules {
    roots: Vec<PythonRoot>,
    by_name: FxHashMap<String, Vec<Entry>>,
    places: FxHashMap<FileId, ModulePlace>,
    /// What the scan holds, for the entries of a vocab.
    pub(crate) own: Arc<OwnPackages>,
}

impl PythonModules {
    /// `files` are in path order.
    pub(crate) fn new<'a>(
        files: impl Iterator<Item = (&'a str, FileId)>,
        roots: Vec<PythonRoot>,
    ) -> Self {
        let root_at: FxHashMap<String, usize> = roots
            .iter()
            .enumerate()
            .rev()
            .map(|(at, root)| (root.dir.clone(), at))
            .collect();
        let mut modules = Self {
            roots,
            ..Self::default()
        };
        for (rel_path, file) in files {
            let ends = rel_path.match_indices('/').map(|(at, _)| at);
            let mut around: Vec<usize> = [0]
                .into_iter()
                .chain(ends)
                .filter_map(|end| root_at.get(&rel_path[..end]).copied())
                .collect();
            around.sort_unstable();
            modules.add(rel_path, file, &around);
        }
        modules
    }

    /// `around` are the roots `file` is under.
    fn add(&mut self, rel_path: &str, file: FileId, around: &[usize]) {
        let folder = &rel_path[..rel_path.rfind('/').map_or(0, |at| at + 1)];
        let own = Arc::make_mut(&mut self.own);
        own.folders.insert(file, folder.into());
        let stem = rel_path.rsplit_once('.').map_or(rel_path, |(stem, _)| stem);
        let ends = stem.match_indices('/').map(|(at, _)| at);
        let paths = ends.chain([stem.len()]).map(|end| stem[..end].to_string());
        own.paths.extend(paths);
        let mut place = None;
        for &root in around {
            let Some((name, is_package)) = path_to_module_name(rel_path, &self.roots[root].dir)
            else {
                continue;
            };
            let source = if is_package {
                folder.trim_end_matches('/')
            } else {
                rel_path
            };
            Arc::make_mut(&mut self.own)
                .names
                .entry(name.clone())
                .or_insert_with(|| source.to_owned());
            self.insert(&name, root, Some(file), is_package);
            for (dot, _) in name.match_indices('.') {
                self.insert(&name[..dot], root, None, true);
            }
            place.get_or_insert((name, is_package, Some(root)));
        }
        let place = place.or_else(|| {
            let (name, is_package) = path_to_module_name(rel_path, "")?;
            Some((name, is_package, None))
        });
        if let Some((name, is_package, root)) = place {
            let dir = rel_path.rsplit_once('/').map_or("", |(dir, _)| dir).into();
            let place = ModulePlace {
                name,
                is_package,
                root,
                dir,
            };
            self.places.insert(file, place);
        }
    }

    /// Packages (`pkg/__init__.py`) shadow modules (`pkg.py`), and both shadow plain folders.
    fn insert(&mut self, name: &str, root: usize, file: Option<FileId>, is_package: bool) {
        if name.is_empty() && file.is_none() {
            return;
        }
        let entry = Entry {
            root,
            file,
            is_package,
        };
        let Some(known) = self.by_name.get_mut(name) else {
            self.by_name.insert(name.into(), vec![entry]);
            return;
        };
        match known.iter_mut().find(|known| known.root == root) {
            None => known.push(entry),
            Some(known) => {
                let rank = |entry: &Entry| (entry.file.is_some(), entry.is_package);
                if rank(&entry) > rank(known) {
                    *known = entry;
                }
            }
        }
    }

    pub(crate) fn place(&self, file: FileId) -> Option<&ModulePlace> {
        self.places.get(&file)
    }

    /// The module that `import name` in `file` means: one under a root the user named, where the
    /// first part that is more than a plain folder decides between several, else the
    /// one next to `file` or under the nearest root around it, else one that a project elsewhere
    /// provides. `None` if there is none, or if several projects have one and nothing says which
    /// is meant.
    pub(crate) fn find(&self, file: FileId, name: &str) -> Option<PythonModule> {
        self.found(file, name, false)
    }

    /// Like [`Self::find`]; a folder that no project declares also counts if it alone has the
    /// module. Good enough to follow a call, where a wrong guess rarely fits.
    pub(crate) fn find_likely(&self, file: FileId, name: &str) -> Option<PythonModule> {
        self.found(file, name, true)
    }

    fn found(&self, file: FileId, name: &str, likely: bool) -> Option<PythonModule> {
        let entries = self.by_name.get(name)?;
        let place = self.places.get(&file)?;
        let mut packages = name.match_indices('.').map(|(dot, _)| &name[..dot]);
        let in_package = |package| self.under(self.named_root(place, package)?, name);
        if let Some(found) = packages.find_map(in_package) {
            return Some(found);
        }
        // A module or package anywhere comes before a plain folder.
        [true, false].into_iter().find_map(|has_file| {
            let entries = || entries.iter().filter(|e| e.file.is_some() == has_file);
            let is_named = |entry: &&Entry| self.roots[entry.root].kind == RootKind::Explicit;
            let nearest = |named: bool| {
                entries()
                    .filter(|entry| !named || is_named(entry))
                    .filter_map(|entry| Some((self.nearness(place, entry.root)?, entry)))
                    .max_by_key(|&(near, _)| near)
                    .map(|(_, entry)| entry)
            };
            let only = |kinds: std::ops::RangeInclusive<RootKind>| {
                let mut entries =
                    entries().filter(|entry| kinds.contains(&self.roots[entry.root].kind));
                let first = entries.next()?;
                // One file can be under several roots.
                let same = |entry: &Entry| has_file && entry.file == first.file;
                entries.all(same).then_some(first)
            };
            let entry = nearest(true)
                .or_else(|| entries().filter(is_named).min_by_key(|entry| entry.root))
                .or_else(|| nearest(false))
                .or_else(|| only(RootKind::Project..=RootKind::Project))
                .or_else(|| only(RootKind::Project..=RootKind::Folder).filter(|_| likely))?;
            Some(self.module(name, entry))
        })
    }

    /// The root named by the user from which `package` comes, if it is more than a plain folder.
    fn named_root(&self, place: &ModulePlace, package: &str) -> Option<usize> {
        let entries = self.by_name.get(package)?.iter();
        let named = entries.filter(|entry| {
            entry.file.is_some() && self.roots[entry.root].kind == RootKind::Explicit
        });
        let roots = named.map(|entry| entry.root);
        // The nearest one around the file, else the first.
        roots.max_by_key(|&root| (self.nearness(place, root), Reverse(root)))
    }

    /// How close a root around a file is; `None` for a root elsewhere.
    fn nearness(&self, place: &ModulePlace, root: usize) -> Option<(bool, usize, bool)> {
        let PythonRoot { dir, kind } = &self.roots[root];
        let around = |dir: &str| is_under(&place.dir, dir);
        // `src` belongs to the project it is in, whose tests and tools import from it.
        let project = match dir.rsplit_once('/').unwrap_or(("", dir)) {
            (project, "src") if *kind == RootKind::Project && !around(dir) => project,
            _ => dir,
        };
        let own = *dir == place.dir && !place.is_package;
        if *kind == RootKind::Own && !own {
            return None;
        }
        around(project).then_some((own, project.len(), project.len() < dir.len()))
    }

    fn module(&self, name: &str, entry: &Entry) -> PythonModule {
        PythonModule {
            name: name.into(),
            root: entry.root,
            file: entry.file,
        }
    }

    /// `module.attribute`, if that is a module.
    pub(crate) fn child(&self, module: &PythonModule, attribute: &str) -> Option<PythonModule> {
        let name = match module.name.as_str() {
            "" => attribute.to_string(),
            parent => format!("{parent}.{attribute}"),
        };
        self.under(module.root, &name)
    }

    fn under(&self, root: usize, name: &str) -> Option<PythonModule> {
        let mut entries = self.by_name.get(name)?.iter();
        let entry = entries.find(|entry| entry.root == root)?;
        Some(self.module(name, entry))
    }

    /// The package a relative import with `level` dots starts from, and the full name of what
    /// it names. `None` if the dots lead out of what is scanned.
    pub(crate) fn relative(
        &self,
        file: FileId,
        level: usize,
        module: &str,
    ) -> Option<(String, Option<PythonModule>)> {
        let place = self.places.get(&file)?;
        let mut parts: Vec<&str> = place.name.split('.').filter(|p| !p.is_empty()).collect();
        // One dot is the package itself, which a module is a part of.
        let up = level - usize::from(place.is_package);
        parts.truncate(parts.len().checked_sub(up)?);
        parts.extend(module.split('.').filter(|part| !part.is_empty()));
        let name = parts.join(".");
        let found = place.root.and_then(|root| {
            self.under(root, &name).or_else(|| {
                // The root itself, which has no file of its own.
                let root = PythonModule {
                    name: String::new(),
                    root,
                    file: None,
                };
                name.is_empty().then_some(root)
            })
        });
        Some((name, found))
    }
}

fn is_under(dir: &str, root: &str) -> bool {
    let rest = dir.strip_prefix(root);
    root.is_empty() || rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
