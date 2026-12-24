//! What the names in a file mean according to its imports, first from the file alone and then
//! with what the project's other files say about the modules it imports.

use crate::cpp_names;
use crate::go_index::{GoWorkspaceMetadata, ImportResolveResult, resolve_import_to_dir};
use crate::go_names::{self, GoImports};
use crate::python_index::{PythonIndexConfig, map_modules, relative_module, resolve_python_roots};
use crate::python_modules::RootKind;
use crate::python_names::{self, DunderAll, PythonExports, PythonImports};
use octo_core::{FileId, FullName, ImportedNames, LanguageId, NormalizedAst, PathExistenceProbe};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

/// What a file imports and passes on to files that import it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImportFacts {
    Python(PythonImports),
    Go(GoImports),
}

/// What the project says some of a file's imports stand for, in place of the name written in
/// the import statement. Sorted by import.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KnownNames(Vec<(Box<str>, Vec<FullName>)>);

impl KnownNames {
    pub(crate) fn get(&self, import: &str) -> Option<&[FullName]> {
        let at = self
            .0
            .binary_search_by(|(known, _)| (**known).cmp(import))
            .ok()?;
        Some(&self.0[at].1)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Fills in what the names of `ast` mean, and returns what the rest of the project needs to know.
pub fn resolve_names(ast: &mut NormalizedAst, known: &KnownNames) -> Option<ImportFacts> {
    let (names, facts) = match ast.language {
        LanguageId::Python => {
            let (names, imports) = python_names::resolve(ast, known);
            (names, Some(ImportFacts::Python(imports)))
        }
        LanguageId::Go => {
            let (names, imports) = go_names::resolve(ast, known);
            (names, Some(ImportFacts::Go(imports)))
        }
        LanguageId::Cpp => (cpp_names::resolve(ast), None),
        LanguageId::C => (ImportedNames::default(), None),
    };
    ast.names = names;
    facts
}

/// The name an import stands for by itself. A relative import keeps its dots until its place in
/// the project is known, so `$X.f(...)` finds `f` and `pkg.m.f(...)` does not.
pub(crate) fn dotted(import: &str) -> FullName {
    let import = import.trim_end_matches(':');
    FullName {
        text: match import.find([':', '*']) {
            Some(at) if import[..at].ends_with('.') => import.replace([':', '*'], ""),
            _ => import.replace([':', '*'], "."),
        },
        certain: !import.contains('*'),
    }
}

/// Only the hashes of names that are looked up, never listed, are kept.
pub(crate) fn name_hash(name: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = rustc_hash::FxHasher::default();
    name.hash(&mut hasher);
    hasher.finish()
}

/// Tells whether it matters to a rule of a language that a name means the second and not the
/// first.
pub type TellsApart<'a> = dyn Fn(LanguageId, &FullName, &[FullName]) -> bool + Sync + 'a;

/// A file as the project's names need it.
pub struct ProjectFile<'a> {
    pub file: FileId,
    pub rel_path: &'a str,
    pub facts: &'a ImportFacts,
}

/// Looks up what the files of a project import in its other modules, and returns what differs
/// from the names written there and matters to a rule.
pub fn known_names(
    files: &[ProjectFile<'_>],
    python: &PythonIndexConfig,
    go: &GoWorkspaceMetadata,
    probe: &mut dyn PathExistenceProbe,
    tells_apart: &TellsApart<'_>,
    pool: Option<&rayon::ThreadPool>,
) -> FxHashMap<FileId, KnownNames> {
    let mut known = known_python_names(files, python, probe, tells_apart, pool);
    known.extend(known_go_names(files, go, probe, tells_apart));
    known
}

/// What a directory of Go files holds.
#[derive(Default)]
struct GoPackage<'a> {
    name: &'a str,
    files: Vec<&'a GoImports>,
}

impl GoPackage<'_> {
    fn declares(&self, name: &str) -> bool {
        let hash = name_hash(name);
        let mut files = self.files.iter();
        files.any(|file| file.declared.binary_search(&hash).is_ok())
    }
}

fn known_go_names(
    files: &[ProjectFile<'_>],
    metadata: &GoWorkspaceMetadata,
    probe: &mut dyn PathExistenceProbe,
    tells_apart: &TellsApart<'_>,
) -> FxHashMap<FileId, KnownNames> {
    let mut go: Vec<(&str, FileId, &GoImports)> = files
        .iter()
        .filter_map(|file| match file.facts {
            ImportFacts::Go(imports) => Some((file.rel_path, file.file, imports)),
            ImportFacts::Python(_) => None,
        })
        .collect();
    // In path order, so that watching and a cold scan read a directory the same way.
    go.sort_unstable_by_key(|&(rel_path, file, _)| (rel_path, file));
    let dir_of = |rel_path: &'_ str| rel_path.rfind('/').unwrap_or(0);
    let mut packages: BTreeMap<&str, GoPackage<'_>> = BTreeMap::new();
    for &(rel_path, _, imports) in &go {
        let package = packages.entry(&rel_path[..dir_of(rel_path)]).or_default();
        // `m_test` in the directory of `m` is a package that nothing imports.
        if package.name.is_empty() || package.name.ends_with("_test") {
            package.name = &imports.package;
        }
        package.files.push(imports);
    }
    let dirs: BTreeSet<String> = packages.keys().map(|dir| dir.to_string()).collect();
    let mut probed = BTreeSet::new();
    let mut known = FxHashMap::default();
    for (rel_path, file, imports) in go {
        let dir = &rel_path[..dir_of(rel_path)];
        let mut changed = Vec::new();
        for import in &imports.uses {
            let Some(at) = import.find([':', '*']) else {
                continue;
            };
            let (path, name) = (&import[..at], &import[at + 1..]);
            let hidden = !name.is_empty() && packages[dir].declares(name);
            let names = match resolve_import_to_dir(path, dir, metadata, &dirs, probe, &mut probed)
            {
                _ if hidden => Vec::new(),
                ImportResolveResult::Local(dir) => {
                    let package = &packages[dir.as_str()];
                    let text = match name {
                        "" => Some(package.name.to_string()),
                        _ => package
                            .declares(name)
                            .then(|| format!("{}.{name}", package.name)),
                    };
                    let certain = true;
                    text.map(|text| FullName { text, certain })
                        .into_iter()
                        .collect()
                }
                ImportResolveResult::MissingLocal | ImportResolveResult::External => continue,
            };
            let written = go_names::go_name(import).unwrap_or(FullName {
                text: String::new(),
                certain: false,
            });
            if names != [written.clone()] && tells_apart(LanguageId::Go, &written, &names) {
                changed.push((import.clone(), names));
            }
        }
        if !changed.is_empty() {
            known.insert(file, KnownNames(changed));
        }
    }
    known
}

fn known_python_names(
    files: &[ProjectFile<'_>],
    config: &PythonIndexConfig,
    probe: &mut dyn PathExistenceProbe,
    tells_apart: &TellsApart<'_>,
    pool: Option<&rayon::ThreadPool>,
) -> FxHashMap<FileId, KnownNames> {
    let mut python: Vec<(&str, FileId, &PythonImports)> = files
        .iter()
        .filter_map(|file| match file.facts {
            ImportFacts::Python(imports) => Some((file.rel_path, file.file, imports)),
            ImportFacts::Go(_) => None,
        })
        .collect();
    python.sort_unstable_by_key(|&(rel_path, file, _)| (rel_path, file));
    let by_path = python
        .iter()
        .map(|&(rel_path, file, _)| (rel_path.to_string(), file))
        .collect();
    let roots = resolve_python_roots(
        python.iter().map(|&(rel_path, _, _)| rel_path),
        config,
        &by_path,
        probe,
        &mut BTreeSet::new(),
    );
    let roots: Vec<String> = roots
        .into_iter()
        .filter(|root| root.kind != RootKind::Own)
        .map(|root| root.dir)
        .collect();
    let (modules, places) = map_modules(
        python.iter().map(|&(rel_path, file, _)| (rel_path, file)),
        &roots,
    );
    let project = PythonProject {
        modules: modules.into_iter().collect(),
        places,
        exports: python
            .iter()
            .map(|&(_, file, imports)| (file, &imports.exports))
            .collect(),
    };
    let known = |&(_, file, imports): &(&str, FileId, &PythonImports)| {
        let known = project.known(file, imports, tells_apart);
        (!known.is_empty()).then_some((file, known))
    };
    match pool {
        Some(pool) => pool.install(|| python.par_iter().filter_map(known).collect()),
        None => python.iter().filter_map(known).collect(),
    }
}

struct PythonProject<'a> {
    modules: FxHashMap<String, FileId>,
    places: FxHashMap<FileId, (String, bool)>,
    exports: FxHashMap<FileId, &'a PythonExports>,
}

/// How many names one import is followed to.
const MAX_MEANINGS: usize = 32;

impl PythonProject<'_> {
    fn known(
        &self,
        file: FileId,
        imports: &PythonImports,
        tells_apart: &TellsApart<'_>,
    ) -> KnownNames {
        let mut known = Vec::new();
        for import in &imports.uses {
            // The import itself, then the attributes read from it.
            let mut end = import.len();
            loop {
                let import = &import[..end];
                let names = self.meanings(file, import);
                let written = dotted(import);
                if names == [written.clone()] {
                    // Nor does the project say anything about what it is read from.
                    break;
                }
                // No name at all: a module that `*` does not take it from, or no such place.
                let placed = !names.is_empty() || import.contains('*');
                if placed && tells_apart(LanguageId::Python, &written, &names) {
                    known.push((import.into(), names));
                }
                let attributes = import.find([':', '*']).map_or(end, |at| at + 1);
                match import[attributes..].rfind('.') {
                    Some(dot) => end = attributes + dot,
                    None if attributes < end && import.as_bytes()[attributes - 1] == b':' => {
                        end = attributes;
                    }
                    None => break,
                }
            }
        }
        known.sort_unstable();
        known.dedup();
        KnownNames(known)
    }

    /// Every name an import in `file` has on its way to where it is defined.
    fn meanings(&self, file: FileId, import: &str) -> Vec<FullName> {
        let mut names = Vec::new();
        let mut seen: Vec<Step> = Vec::new();
        let import = import.to_string();
        let mut pending = vec![Step {
            file,
            import,
            certain: true,
        }];
        while let Some(step) = pending.pop() {
            if seen.contains(&step) || seen.len() == MAX_MEANINGS {
                continue;
            }
            self.follow(&step, &mut names, &mut pending);
            seen.push(step);
        }
        names
    }

    fn follow(&self, step: &Step, names: &mut Vec<FullName>, pending: &mut Vec<Step>) {
        let Step {
            file,
            ref import,
            mut certain,
        } = *step;
        let Some(at) = import.find([':', '*']) else {
            return;
        };
        let Some(mut module) = self.absolute(file, &import[..at]) else {
            return;
        };
        let mut attributes = import[at + 1..].split('.').filter(|part| !part.is_empty());
        let mut rest = &import[at + 1..];
        if import.as_bytes()[at] == b'*'
            && let Some(name) = attributes.clone().next()
        {
            let source = self.modules.get(&module);
            match source.map_or(Exported::Perhaps, |&source| {
                self.exported(source, name, &mut Vec::new())
            }) {
                Exported::Yes => {}
                Exported::Perhaps => certain = false,
                Exported::No => return,
            }
        }
        let text = if rest.is_empty() {
            module.clone()
        } else {
            format!("{module}.{rest}")
        };
        if !names.iter().any(|name| name.text == text) {
            names.push(FullName { text, certain });
        }
        while let Some(&file) = self.modules.get(&module)
            && let Some(attribute) = attributes.next()
        {
            let exports = self.exports[&file];
            rest = &rest[attribute.len()..];
            if let Some(imports) = exports.imports(attribute) {
                pending.extend(imports.iter().map(|import| {
                    // `m:` + `.x` is `m:x`.
                    let rest = match import.ends_with(':') {
                        true => rest.trim_start_matches('.'),
                        false => rest,
                    };
                    Step {
                        file,
                        import: format!("{import}{rest}"),
                        certain,
                    }
                }));
                return;
            }
            if exports.defines(attribute) {
                return;
            }
            let inner = match module.as_str() {
                "" => attribute.to_string(),
                _ => format!("{module}.{attribute}"),
            };
            if !self.modules.contains_key(&inner) {
                let stars = exports.stars.iter();
                pending.extend(stars.map(|star| Step {
                    file,
                    import: format!("{star}*{attribute}{rest}"),
                    certain,
                }));
                return;
            }
            module = inner;
            rest = rest.trim_start_matches('.');
        }
    }

    fn absolute(&self, file: FileId, module: &str) -> Option<String> {
        let name = module.trim_start_matches('.');
        match module.len() - name.len() {
            0 => Some(name.to_string()),
            level => {
                let place = self.places.get(&file)?;
                let packages = place.0.split('.').filter(|part| !part.is_empty()).count();
                // Dots that lead out of what is scanned lead nowhere known.
                let inside = level <= packages + usize::from(place.1);
                inside.then(|| relative_module(place, level, Some(name)))?
            }
        }
    }

    /// Whether `from m import *` takes `name` from the module in `file`.
    fn exported(&self, file: FileId, name: &str, seen: &mut Vec<FileId>) -> Exported {
        let exports = self.exports[&file];
        let has = exports.imports(name).is_some() || exports.defines(name);
        match &exports.all {
            DunderAll::Listed(names) if names.iter().any(|listed| **listed == *name) => {
                Exported::Yes
            }
            DunderAll::Listed(_) => Exported::No,
            DunderAll::Unknown => Exported::Perhaps,
            DunderAll::Missing if name.starts_with('_') => Exported::No,
            DunderAll::Missing if has => Exported::Yes,
            // Modules that import `*` from each other add nothing the second time.
            DunderAll::Missing if seen.contains(&file) => Exported::No,
            DunderAll::Missing => {
                seen.push(file);
                let stars = exports.stars.iter().map(|star| {
                    let source = self
                        .absolute(file, star)
                        .and_then(|module| self.modules.get(&module));
                    source.map_or(Exported::Perhaps, |&source| {
                        self.exported(source, name, seen)
                    })
                });
                stars.max().unwrap_or(Exported::No)
            }
        }
    }
}

/// An import in a file, on the way from a use to where the name is defined.
#[derive(Eq, PartialEq)]
struct Step {
    file: FileId,
    import: String,
    certain: bool,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Exported {
    No,
    Perhaps,
    Yes,
}
