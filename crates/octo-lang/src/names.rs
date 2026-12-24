//! What the names in a file mean according to its imports, first from the file alone and then
//! with what the project's other files say about the modules it imports.

use crate::ParseLimits;
use crate::cpp_names;
use crate::go_index::{GoWorkspaceMetadata, ImportResolveResult, resolve_import_to_dir};
use crate::go_names::{self, GoImports};
use crate::python_index::{PythonIndexConfig, resolve_python_roots};
use crate::python_modules::PythonModules;
use crate::python_names::{self, DunderAll, PythonExports, PythonImports};
use octo_core::{
    FileId, FullName, ImportedNames, LanguageId, NameChange, NameChanges, NormalizedAst,
    PathExistenceProbe, RuleId,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// One import of a name.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Import {
    /// As written: with the dots of a relative import in Python, a whole path in Go.
    pub(crate) module: Arc<str>,
    /// What is taken from the module, with dots; empty for the module itself.
    pub(crate) path: Box<str>,
    /// The import takes everything the module has, which may or may not include `path`.
    pub(crate) star: bool,
}

impl Import {
    pub(crate) fn module(module: Arc<str>) -> Self {
        Self::name(module, "")
    }

    pub(crate) fn name(module: Arc<str>, path: impl Into<Box<str>>) -> Self {
        Self {
            module,
            path: path.into(),
            star: false,
        }
    }

    pub(crate) fn star(module: Arc<str>, path: impl Into<Box<str>>) -> Self {
        Self {
            star: true,
            ..Self::name(module, path)
        }
    }

    /// `import.attributes`.
    fn with(&self, attributes: &str) -> Self {
        let path = join(&self.path, attributes).into();
        Self {
            path,
            ..self.clone()
        }
    }
}

fn join(base: &str, attributes: &str) -> String {
    match (base, attributes) {
        ("", only) | (only, "") => only.to_string(),
        _ => format!("{base}.{attributes}"),
    }
}

/// Everything a name may be at one place.
#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Meaning {
    /// Imports that take everything are in the order they run.
    pub(crate) imports: Vec<Import>,
    /// The file may also bind the name to something of its own.
    pub(crate) own: bool,
    /// Whatever else binds the name runs before one of the imports that take everything.
    pub(crate) replaced: bool,
}

impl Meaning {
    pub(crate) fn of(import: Import) -> Self {
        Self {
            imports: vec![import],
            ..Self::default()
        }
    }

    fn is_explicit(&self) -> bool {
        self.own || self.imports.iter().any(|import| !import.star)
    }

    /// The names that `meaning.attributes` has. `alone` tells them for an import of which the
    /// project says nothing.
    pub(crate) fn names(
        &self,
        attributes: &str,
        targets: &ImportTargets,
        alone: impl Fn(&Import) -> Option<FullName>,
    ) -> Vec<FullName> {
        match targets.get(self, attributes) {
            Some(names) => names.to_vec(),
            None => self.names_alone(attributes, alone),
        }
    }

    fn names_alone(
        &self,
        attributes: &str,
        alone: impl Fn(&Import) -> Option<FullName>,
    ) -> Vec<FullName> {
        // Whether an unknown module has the name is only worth a guess if nothing else binds it.
        let explicit = self.is_explicit();
        self.imports
            .iter()
            .filter(|import| !(explicit && import.star))
            .filter_map(|import| alone(&import.with(attributes)))
            .map(|name| FullName {
                or_own: self.own,
                ..name
            })
            .collect()
    }
}

/// What a file's names were found to mean, each with the attributes read from it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct UsedImports {
    names: BTreeMap<Meaning, BTreeSet<Box<str>>>,
    /// The modules that import statements name.
    pub(crate) modules: BTreeSet<Import>,
    /// See [`NameChanges::attributes`].
    pub(crate) attributes: BTreeSet<Box<str>>,
}

impl UsedImports {
    pub(crate) fn add(&mut self, meaning: &Meaning, attributes: &str) {
        if !self.names.contains_key(meaning) {
            self.names.insert(meaning.clone(), BTreeSet::new());
        }
        if let Some(known) = self.names.get_mut(meaning)
            && !known.contains(attributes)
        {
            known.insert(attributes.into());
        }
    }
}

/// What a file imports and passes on to files that import it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImportFacts {
    Python(PythonImports),
    Go(GoImports),
}

/// What the project says some of a file's imports stand for, in place of the name written in
/// the import statement.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImportTargets(BTreeMap<Meaning, BTreeMap<Box<str>, Vec<FullName>>>);

impl ImportTargets {
    pub(crate) fn get(&self, meaning: &Meaning, attributes: &str) -> Option<&[FullName]> {
        Some(self.0.get(meaning)?.get(attributes)?)
    }

    fn insert(&mut self, meaning: &Meaning, attributes: &str, names: Vec<FullName>) {
        let of_meaning = self.0.entry(meaning.clone()).or_default();
        of_meaning.insert(attributes.into(), names);
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every full name in it.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        let names = self.0.values().flat_map(BTreeMap::values).flatten();
        names.map(|name| name.text.as_str())
    }
}

/// What the names of one file mean.
pub(crate) struct ResolvedNames {
    pub(crate) names: ImportedNames,
    pub(crate) facts: Option<ImportFacts>,
    /// Some names have more meanings than were followed.
    pub(crate) exceeded: bool,
}

/// `None` if `limits` ended it.
pub(crate) fn resolve(
    ast: &NormalizedAst,
    targets: &ImportTargets,
    limits: &ParseLimits<'_>,
) -> Option<ResolvedNames> {
    let (names, facts, exceeded) = match ast.language {
        LanguageId::Python => {
            let found = python_names::resolve(ast, targets, limits)?;
            let facts = ImportFacts::Python(found.imports);
            (found.names, Some(facts), found.exceeded)
        }
        LanguageId::Go => {
            let (names, imports) = go_names::resolve(ast, targets, limits)?;
            (names, Some(ImportFacts::Go(imports)), false)
        }
        LanguageId::Cpp => (cpp_names::resolve(ast, limits)?, None, false),
        LanguageId::C => (ImportedNames::default(), None, false),
    };
    Some(ResolvedNames {
        names,
        facts,
        exceeded,
    })
}

/// Only the hashes of names that are looked up, never listed, are kept.
pub(crate) fn name_hash(name: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = rustc_hash::FxHasher::default();
    name.hash(&mut hasher);
    hasher.finish()
}

/// Returns the rules of a language whose results may differ when the names of one file change
/// like this.
pub type RulesThatTell<'a> = dyn Fn(LanguageId, &NameChanges) -> Vec<RuleId> + Sync + 'a;

/// A file as following its imports needs it.
pub struct ProjectFile<'a> {
    pub file: FileId,
    pub rel_path: &'a str,
    pub facts: &'a ImportFacts,
}

/// What following the imports of a project's files into its other files gives.
#[derive(Debug, Default)]
pub struct FollowedImports {
    /// The files in which some rule can tell the difference.
    pub files: FxHashMap<FileId, FollowedFile>,
    /// Files with an import that leads to more names than are followed.
    pub exceeded: BTreeSet<FileId>,
    /// Paths of files that are not scanned and whose coming or going may change all this.
    pub asked: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FollowedFile {
    pub targets: ImportTargets,
    /// The rules that can tell the difference, sorted. The others find the same with either
    /// names.
    pub rules: Vec<RuleId>,
}

/// Notes which paths were asked for.
struct Asking<'a> {
    probe: &'a mut dyn PathExistenceProbe,
    asked: BTreeSet<String>,
}

impl PathExistenceProbe for Asking<'_> {
    fn exists(&mut self, path: &str) -> bool {
        if !self.asked.contains(path) {
            self.asked.insert(path.to_string());
        }
        self.probe.exists(path)
    }
}

/// Follows what the files of a project import into its other files.
pub fn follow_imports(
    files: &[ProjectFile<'_>],
    python: &PythonIndexConfig,
    go: &GoWorkspaceMetadata,
    probe: &mut dyn PathExistenceProbe,
    rules_that_tell: &RulesThatTell<'_>,
    pool: Option<&rayon::ThreadPool>,
) -> FollowedImports {
    let mut probe = Asking {
        probe,
        asked: BTreeSet::new(),
    };
    let mut followed = FollowedImports::default();
    let mut add = |(file, found): (FileId, Following)| {
        if found.exceeded {
            followed.exceeded.insert(file);
        }
        if !found.file.rules.is_empty() {
            followed.files.insert(file, found.file);
        }
    };
    follow_python(files, python, &mut probe, rules_that_tell, pool)
        .into_iter()
        .for_each(&mut add);
    follow_go(files, go, &mut probe, rules_that_tell)
        .into_iter()
        .for_each(&mut add);
    followed.asked = probe.asked;
    followed
}

/// What is found while following the imports of one file.
#[derive(Default)]
struct Following {
    file: FollowedFile,
    changes: NameChanges,
    exceeded: bool,
}

impl Following {
    /// Records what a name means in the project, and whether that differs from what the file
    /// says.
    fn add(&mut self, meaning: &Meaning, attributes: &str, change: NameChange) -> bool {
        let differs = change.alone != change.in_project;
        if differs {
            let names = change.in_project.clone();
            self.file.targets.insert(meaning, attributes, names);
            self.changes.names.push(change);
        } else {
            let count = attributes.split('.').filter(|part| !part.is_empty());
            self.changes.others.push((change, count.count()));
        }
        differs
    }

    /// Like [`Self::add`], for the module in an import statement.
    fn add_module(&mut self, module: &Meaning, change: NameChange) {
        if change.alone != change.in_project {
            let names = change.in_project.clone();
            self.file.targets.insert(module, "", names);
        }
        self.changes.others.push((change, 0));
    }

    fn finish(mut self, language: LanguageId, rules_that_tell: &RulesThatTell<'_>) -> Self {
        // Not kept, since there are many in a large project.
        let changes = std::mem::take(&mut self.changes);
        if !self.file.targets.is_empty() {
            self.file.rules = rules_that_tell(language, &changes);
        }
        self
    }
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

fn follow_go(
    files: &[ProjectFile<'_>],
    metadata: &GoWorkspaceMetadata,
    probe: &mut dyn PathExistenceProbe,
    rules_that_tell: &RulesThatTell<'_>,
) -> Vec<(FileId, Following)> {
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
    // `m_test` in the directory of `m` is a package of its own, which nothing imports.
    let is_test = |rel_path: &str, imports: &GoImports| {
        rel_path.ends_with("_test.go") && imports.package.ends_with("_test")
    };
    let mut packages: BTreeMap<(&str, bool), GoPackage<'_>> = BTreeMap::new();
    for &(rel_path, _, imports) in &go {
        let at = (&rel_path[..dir_of(rel_path)], is_test(rel_path, imports));
        let package = packages.entry(at).or_default();
        if package.name.is_empty() {
            package.name = &imports.package;
        }
        package.files.push(imports);
    }
    let dirs = packages.keys().filter(|(_, is_test)| !is_test);
    let dirs: BTreeSet<String> = dirs.map(|(dir, _)| dir.to_string()).collect();
    let mut probed = BTreeSet::new();
    let mut follow = |(rel_path, file, imports): (&str, FileId, &GoImports)| {
        let dir = &rel_path[..dir_of(rel_path)];
        let mut found = Following::default();
        for import in &imports.uses {
            let name = &*import.path;
            let hidden =
                !name.is_empty() && packages[&(dir, is_test(rel_path, imports))].declares(name);
            let target =
                resolve_import_to_dir(&import.module, dir, metadata, &dirs, probe, &mut probed);
            let in_project = match target {
                _ if hidden => Vec::new(),
                ImportResolveResult::Local(dir) => {
                    let package = &packages[&(dir.as_str(), false)];
                    let has = name.is_empty() || package.declares(name);
                    let text = has.then(|| join(package.name, name));
                    text.map(FullName::sure).into_iter().collect()
                }
                ImportResolveResult::MissingLocal | ImportResolveResult::External => continue,
            };
            let meaning = Meaning::of(import.clone());
            let change = NameChange {
                alone: meaning.names_alone("", go_names::name_alone),
                in_project,
            };
            found.add(&meaning, "", change);
        }
        (file, found.finish(LanguageId::Go, rules_that_tell))
    };
    go.into_iter().map(&mut follow).collect()
}

fn follow_python(
    files: &[ProjectFile<'_>],
    config: &PythonIndexConfig,
    probe: &mut dyn PathExistenceProbe,
    rules_that_tell: &RulesThatTell<'_>,
    pool: Option<&rayon::ThreadPool>,
) -> Vec<(FileId, Following)> {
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
    let paths = python.iter().map(|&(rel_path, _, _)| rel_path);
    let roots = resolve_python_roots(paths, config, &by_path, probe, &mut BTreeSet::new());
    let files = python.iter().map(|&(rel_path, file, _)| (rel_path, file));
    let project = PythonProject {
        modules: PythonModules::new(files, roots),
        exports: python
            .iter()
            .map(|&(_, file, imports)| (file, &imports.exports))
            .collect(),
    };
    let follow = |&(_, file, imports): &(&str, FileId, &PythonImports)| {
        let found = project.follow_file(file, imports);
        (file, found.finish(LanguageId::Python, rules_that_tell))
    };
    match pool {
        Some(pool) => pool.install(|| python.par_iter().map(follow).collect()),
        None => python.iter().map(follow).collect(),
    }
}

struct PythonProject<'a> {
    modules: PythonModules,
    exports: FxHashMap<FileId, &'a PythonExports>,
}

/// How many steps one name is followed.
const MAX_STEPS: usize = 32;

impl PythonProject<'_> {
    fn follow_file(&self, file: FileId, imports: &PythonImports) -> Following {
        let mut found = Following::default();
        for (meaning, used) in &imports.uses.names {
            for attributes in used {
                // The longest name, then what each attribute is read from.
                let mut attributes = &**attributes;
                loop {
                    let change = self.change(file, meaning, attributes, &mut found.exceeded);
                    // If the project says nothing about it, nor does it about what it is read
                    // from.
                    if !found.add(meaning, attributes, change) || attributes.is_empty() {
                        break;
                    }
                    attributes = attributes.rfind('.').map_or("", |dot| &attributes[..dot]);
                }
            }
        }
        found.changes.attributes = imports.uses.attributes.iter().cloned().collect();
        for module in &imports.uses.modules {
            let meaning = Meaning::of(module.clone());
            let change = self.change(file, &meaning, "", &mut found.exceeded);
            found.add_module(&meaning, change);
        }
        found
    }

    fn change(
        &self,
        file: FileId,
        meaning: &Meaning,
        attributes: &str,
        exceeded: &mut bool,
    ) -> NameChange {
        NameChange {
            alone: meaning.names_alone(attributes, python_names::name_alone),
            in_project: self.names(file, meaning, attributes, exceeded),
        }
    }

    /// Every name that `meaning.attributes` in `file` has on its way to where it is defined.
    fn names(
        &self,
        file: FileId,
        meaning: &Meaning,
        attributes: &str,
        exceeded: &mut bool,
    ) -> Vec<FullName> {
        let mut names = Vec::new();
        let mut seen: Vec<Step> = Vec::new();
        let mut pending = vec![Step {
            file,
            meaning: meaning.clone(),
            attributes: attributes.into(),
            certain: true,
            or_own: false,
        }];
        while let Some(step) = pending.pop() {
            if seen.contains(&step) {
                continue;
            }
            if seen.len() == MAX_STEPS {
                *exceeded = true;
                break;
            }
            for (import, certain, or_own) in self.choose(&step) {
                self.follow(
                    step.file,
                    &import,
                    certain,
                    or_own,
                    &mut names,
                    &mut pending,
                );
            }
            seen.push(step);
        }
        names
    }

    /// Which imports of a name count: the last `*` whose module has it replaces what came
    /// before, and one that is not known only counts if nothing else binds the name.
    fn choose(&self, step: &Step) -> Vec<(Import, bool, bool)> {
        let meaning = &step.meaning;
        let brings = |import: &Import| {
            let name = import.path.split('.').next().unwrap_or("");
            self.star_brings(step.file, &import.module, name, &mut Vec::new())
        };
        let stars: Vec<(&Import, Exported)> = meaning
            .imports
            .iter()
            .filter(|import| import.star)
            .map(|import| (import, brings(import)))
            .collect();
        let last = stars.iter().rfind(|(_, brings)| *brings == Exported::Yes);
        let explicit = meaning.imports.iter().filter(|import| !import.star);
        let chosen: Vec<(&Import, bool)> = match last {
            Some((star, _)) if meaning.replaced => vec![(star, true)],
            Some((star, _)) => explicit
                .chain([*star])
                .map(|import| (import, true))
                .collect(),
            None if meaning.is_explicit() => explicit.map(|import| (import, true)).collect(),
            None => stars
                .iter()
                .filter(|(_, brings)| *brings == Exported::Perhaps)
                .map(|&(import, _)| (import, false))
                .collect(),
        };
        let own = meaning.own && !(last.is_some() && meaning.replaced);
        let chosen = chosen.into_iter().map(|(import, certain)| {
            let import = import.with(&step.attributes);
            (import, step.certain && certain, step.or_own || own)
        });
        chosen.collect()
    }

    fn follow(
        &self,
        file: FileId,
        import: &Import,
        certain: bool,
        or_own: bool,
        names: &mut Vec<FullName>,
        pending: &mut Vec<Step>,
    ) {
        let written = import.module.trim_start_matches('.');
        let (name, mut module) = match import.module.len() - written.len() {
            0 => (written.to_string(), self.modules.find(file, written)),
            level => match self.modules.relative(file, level, written) {
                Some(found) => found,
                None => {
                    // Dots that lead out of what is scanned lead nowhere known.
                    let name = python_names::name_alone(import);
                    return names.extend(name.map(|name| FullName { or_own, ..name }));
                }
            },
        };
        let text = join(&name, &import.path);
        match names.iter_mut().find(|name| name.text == text) {
            Some(known) => {
                known.certain |= certain;
                known.or_own |= or_own;
            }
            None if certain || python_names::is_guessable(&import.path) => names.push(FullName {
                text,
                certain,
                or_own,
            }),
            None => {}
        }
        let mut rest = &*import.path;
        while let Some(found) = module
            && !rest.is_empty()
        {
            let (attribute, after) = rest.split_once('.').unwrap_or((rest, ""));
            let inner = self.modules.child(&found, attribute);
            let Some((source, exports)) = found.file.map(|file| (file, self.exports[&file])) else {
                (module, rest) = (inner, after);
                continue;
            };
            let meaning = match exports.imports(attribute) {
                Some(meaning) => meaning.clone(),
                None if exports.defines(attribute) => return,
                None if inner.is_some() => {
                    (module, rest) = (inner, after);
                    continue;
                }
                None => Meaning {
                    imports: exports
                        .stars
                        .iter()
                        .map(|star| Import::star(Arc::clone(star), attribute))
                        .collect(),
                    ..Meaning::default()
                },
            };
            pending.push(Step {
                file: source,
                meaning,
                attributes: after.into(),
                certain,
                or_own,
            });
            return;
        }
    }

    /// Whether `from module import *` in `file` brings `name`.
    fn star_brings(
        &self,
        file: FileId,
        module: &str,
        name: &str,
        seen: &mut Vec<FileId>,
    ) -> Exported {
        let written = module.trim_start_matches('.');
        let found = match module.len() - written.len() {
            0 => self.modules.find(file, written),
            level => {
                let found = self.modules.relative(file, level, written);
                found.and_then(|(_, found)| found)
            }
        };
        // Modules that a folder without an `__init__.py` holds are not taken from it, but it may
        // stand for a package elsewhere.
        found
            .and_then(|module| module.file)
            .map_or(Exported::Perhaps, |source| {
                self.exported(source, name, seen)
            })
    }

    /// Whether `from m import *` takes `name` from the module in `file`.
    fn exported(&self, file: FileId, name: &str, seen: &mut Vec<FileId>) -> Exported {
        let exports = self.exports[&file];
        let has = exports.imports(name).is_some_and(|meaning| {
            // What only a `*` may bring to the module is asked for below.
            meaning.is_explicit()
        }) || exports.defines(name);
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
                let stars = exports.stars.iter();
                let stars = stars.map(|star| self.star_brings(file, star, name, seen));
                stars.max().unwrap_or(Exported::No)
            }
        }
    }
}

/// A name in a file, on the way from a use to where it is defined.
#[derive(Eq, PartialEq)]
struct Step {
    file: FileId,
    meaning: Meaning,
    attributes: Box<str>,
    certain: bool,
    or_own: bool,
}

#[derive(Copy, Clone, Eq, Ord, PartialEq, PartialOrd)]
enum Exported {
    No,
    Perhaps,
    Yes,
}
