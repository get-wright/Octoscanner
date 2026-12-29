//! What the names in a file mean according to its imports, first from the file alone and then
//! with what the project's other files say about the modules it imports.

use crate::ParseLimits;
use crate::cpp_names;
use crate::go_index::{GoWorkspaceMetadata, ImportResolveResult, resolve_import_to_dir};
use crate::go_names::{self, GoImports};
use crate::python_index::{PythonIndexConfig, resolve_python_roots};
use crate::python_modules::{PythonModule, PythonModules};
use crate::python_names::{self, DunderAll, PythonExports, PythonImports};
use octo_core::{
    AstNodeId, FileId, FullName, ImportedNames, LanguageId, NormalizedAst, PathExistenceProbe,
    RuleId,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// One import of a name.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Import {
    /// As written: with the dots of a relative import in Python, a whole path in Go.
    pub(crate) module: Arc<str>,
    /// What is taken from the module, with dots; empty for the module itself.
    pub(crate) path: Box<str>,
    pub(crate) star: Star,
}

/// Whether an import takes everything the module has, which may or may not include its `path`,
/// and on which of the ways to the name it runs. What came before counts on the others.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Star {
    No,
    Always,
    /// Without a [`Star::Maybe`], every way has one of these.
    Either,
    Maybe,
}

impl Import {
    pub(crate) fn module(module: Arc<str>) -> Self {
        Self::name(module, "")
    }

    pub(crate) fn name(module: Arc<str>, path: impl Into<Box<str>>) -> Self {
        Self {
            module,
            path: path.into(),
            star: Star::No,
        }
    }

    pub(crate) fn is_star(&self) -> bool {
        self.star != Star::No
    }

    /// `import.attributes`.
    pub(crate) fn with(&self, attributes: &str) -> Self {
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

/// Asks imports that take everything whether they bring a name, the last one first, until every
/// way to the name has one that does. Returns whether it came to that.
pub(crate) fn stars_that_count<'a>(
    stars: impl DoubleEndedIterator<Item = &'a Import> + Clone,
    mut brings: impl FnMut(&'a Import) -> bool,
) -> bool {
    let not_always = stars.clone().filter(|star| star.star != Star::Always);
    let mut open = not_always.count();
    for star in stars.rev() {
        if brings(star) {
            open -= usize::from(star.star == Star::Either);
            if star.star == Star::Always || open == 0 {
                return true;
            }
        }
    }
    false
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
    /// For the package `a`, the modules in it that have been imported: `a.b`.
    pub(crate) loaded: Vec<Box<str>>,
}

impl Meaning {
    pub(crate) fn of(import: Import) -> Self {
        Self {
            imports: vec![import],
            ..Self::default()
        }
    }

    /// Whether every import that binds the name takes a module itself, and nothing else binds
    /// it. `from a import b` may give a module or an object. Asked of a name that is imported.
    pub(crate) fn is_only_module(&self) -> bool {
        !self.own && self.imports.iter().all(|import| import.path.is_empty())
    }

    /// Whether one import binds the name, and nothing else may.
    pub(crate) fn is_one_import(&self) -> bool {
        !self.own && matches!(&self.imports[..], [import] if !import.is_star())
    }

    fn is_explicit(&self) -> bool {
        self.own || self.imports.iter().any(|import| !import.is_star())
    }

    /// The names it stands for. `alone` tells them for an import of which the project says
    /// nothing.
    pub(crate) fn names(
        &self,
        targets: &ImportTargets,
        alone: impl Fn(&Import) -> Option<FullName>,
    ) -> Vec<FullName> {
        match targets.get(self, "") {
            Some(names) => names.to_vec(),
            None => self.names_alone("", alone),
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
            .filter(|import| !(explicit && import.is_star()))
            .filter_map(|import| alone(&import.with(attributes)))
            .map(|name| FullName {
                or_own: self.own,
                ..name
            })
            .collect()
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

/// What the identifiers of a file that may be imported mean at their place, by the file alone.
#[derive(Clone, Debug, Default)]
pub struct Meanings {
    pub(crate) imports: FxHashMap<AstNodeId, Arc<Meaning>>,
    /// Which written values a name may hold.
    pub(crate) values: FxHashMap<AstNodeId, Held>,
    /// The same for the names of the module at its end.
    pub(crate) of_module: BTreeMap<Box<str>, Held>,
    /// And for those that each class body binds.
    pub(crate) of_classes: FxHashMap<AstNodeId, BTreeMap<Box<str>, OfClass>>,
    /// What a name of the module also was when the function that uses it ran while the module
    /// loaded, beside what `imports` and `values` say.
    pub(crate) older: FxHashMap<AstNodeId, OlderName>,
}

#[derive(Clone, Debug)]
pub(crate) struct OlderName {
    pub(crate) meaning: Option<Arc<Meaning>>,
    pub(crate) held: Held,
}

/// What a name is at the end of a class body.
#[derive(Clone, Debug)]
pub(crate) struct OfClass {
    pub(crate) held: Held,
    /// Whether a way through the body does not bind it.
    pub(crate) may_be_missing: bool,
}

/// The values a name may hold, as names written in assignments and the like.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Held {
    pub(crate) values: Vec<AstNodeId>,
    /// Whether it may hold something else.
    pub(crate) other: bool,
}

/// What the names of one file mean.
#[derive(Default)]
pub(crate) struct ResolvedNames {
    pub(crate) names: ImportedNames,
    pub(crate) facts: Option<ImportFacts>,
    pub(crate) meanings: Meanings,
    /// Some names have more meanings than were followed.
    pub(crate) exceeded: bool,
}

/// `None` if `limits` ended it.
pub(crate) fn resolve(
    ast: &NormalizedAst,
    targets: &ImportTargets,
    limits: &ParseLimits<'_>,
) -> Option<ResolvedNames> {
    match ast.language {
        LanguageId::Python => python_names::resolve(ast, targets, limits),
        LanguageId::Go => go_names::resolve(ast, targets, limits),
        LanguageId::Cpp => cpp_names::resolve(ast, limits),
        LanguageId::C => Some(ResolvedNames::default()),
    }
}

/// Returns the rules of a language whose results may differ in a file in which something no
/// longer has one of these names, or has it now.
pub type RulesThatTell<'a> = dyn Fn(LanguageId, &BTreeSet<&str>) -> Vec<RuleId> + Sync + 'a;

/// What following the imports of a project's files into its other files gives.
#[derive(Debug, Default)]
pub struct FollowedImports {
    /// Source available to vocab entries, even in a scan without taint rules.
    pub packages: ScannedPackages,
    /// The files in which some rule can tell the difference.
    pub files: FxHashMap<FileId, FollowedFile>,
    /// Files with an import that leads to more names than are followed.
    pub exceeded: BTreeSet<FileId>,
    /// Paths of files that are not scanned and whose coming or going may change all this.
    pub asked: BTreeSet<String>,
}

#[derive(Debug, Default)]
pub struct ScannedPackages {
    pub python: Arc<octo_core::OwnPackages>,
    pub go_dirs: BTreeSet<String>,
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

/// Follows what the files of a project import into its other files. Each comes with its path and
/// what it imports.
pub fn follow_imports<'a>(
    files: impl Iterator<Item = (FileId, &'a str, &'a ImportFacts)>,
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
    let (mut python_files, mut go_files) = (Vec::new(), Vec::new());
    for (file, rel_path, facts) in files {
        match facts {
            ImportFacts::Python(imports) => python_files.push((rel_path, file, imports)),
            ImportFacts::Go(imports) => go_files.push((rel_path, file, imports)),
        }
    }
    // In path order, so that watching and a cold scan look at them the same way.
    python_files.sort_unstable_by_key(|&(rel_path, file, _)| (rel_path, file));
    go_files.sort_unstable_by_key(|&(rel_path, file, _)| (rel_path, file));
    let mut followed = FollowedImports::default();
    let mut add = |(file, found): (FileId, Following)| {
        if found.exceeded {
            followed.exceeded.insert(file);
        }
        if !found.file.rules.is_empty() {
            followed.files.insert(file, found.file);
        }
    };
    follow_python(
        &python_files,
        python,
        &mut probe,
        rules_that_tell,
        pool,
        &mut followed.packages.python,
    )
    .into_iter()
    .for_each(&mut add);
    follow_go(
        &go_files,
        go,
        &mut probe,
        rules_that_tell,
        &mut followed.packages.go_dirs,
    )
    .into_iter()
    .for_each(&mut add);
    followed.asked = probe.asked;
    followed
}

/// What is found while following the imports of one file.
#[derive(Default)]
struct Following {
    file: FollowedFile,
    /// The names that something in the file has only by itself or only in the project.
    changed: BTreeSet<String>,
    exceeded: bool,
}

impl Following {
    /// Records what a name means in the project if the file `alone` says something else.
    fn add(
        &mut self,
        meaning: &Meaning,
        attributes: &str,
        alone: Vec<FullName>,
        in_project: Vec<FullName>,
    ) -> bool {
        let differs = alone != in_project;
        if differs {
            let gone = alone.iter().filter(|name| !in_project.contains(name));
            let new = in_project.iter().filter(|name| !alone.contains(name));
            let changed = gone.chain(new).map(|name| name.text.clone());
            self.changed.extend(changed);
            self.file.targets.insert(meaning, attributes, in_project);
        }
        differs
    }

    fn finish(mut self, language: LanguageId, rules_that_tell: &RulesThatTell<'_>) -> Self {
        // Not kept, since there are many in a large project.
        let changed = std::mem::take(&mut self.changed);
        if !self.file.targets.is_empty() {
            let changed = changed.iter().map(String::as_str).collect();
            self.file.rules = rules_that_tell(language, &changed);
        }
        self
    }
}

fn follow_go(
    files: &[(&str, FileId, &GoImports)],
    metadata: &GoWorkspaceMetadata,
    probe: &mut dyn PathExistenceProbe,
    rules_that_tell: &RulesThatTell<'_>,
    scanned_dirs: &mut BTreeSet<String>,
) -> Vec<(FileId, Following)> {
    let dir_of = |rel_path: &'_ str| rel_path.rfind('/').unwrap_or(0);
    let mut packages: BTreeMap<String, &str> = BTreeMap::new();
    for &(rel_path, _, imports) in files {
        // `m_test` in the directory of `m` is a package of its own, which nothing imports.
        let is_test = rel_path.ends_with("_test.go") && imports.package.ends_with("_test");
        if !is_test && !imports.package.is_empty() {
            let dir = rel_path[..dir_of(rel_path)].to_string();
            packages.entry(dir).or_insert(&imports.package);
        }
    }
    let dirs: BTreeSet<String> = packages.keys().cloned().collect();
    let mut probed = BTreeSet::new();
    let follow = |&(rel_path, file, imports): &(&str, FileId, &GoImports)| {
        let dir = &rel_path[..dir_of(rel_path)];
        let mut found = Following::default();
        for import in &imports.uses {
            let target =
                resolve_import_to_dir(&import.module, dir, metadata, &dirs, probe, &mut probed);
            if let ImportResolveResult::Local(dir) = target {
                let meaning = Meaning::of(import.clone());
                let alone = meaning.names_alone("", go_names::name_alone);
                found.add(&meaning, "", alone, vec![FullName::sure(packages[&dir])]);
            }
        }
        (file, found.finish(LanguageId::Go, rules_that_tell))
    };
    let results = files.iter().map(follow).collect();
    *scanned_dirs = dirs;
    results
}

fn follow_python(
    files: &[(&str, FileId, &PythonImports)],
    config: &PythonIndexConfig,
    probe: &mut dyn PathExistenceProbe,
    rules_that_tell: &RulesThatTell<'_>,
    pool: Option<&rayon::ThreadPool>,
    scanned: &mut Arc<octo_core::OwnPackages>,
) -> Vec<(FileId, Following)> {
    let by_path = files
        .iter()
        .map(|&(rel_path, file, _)| (rel_path.to_string(), file))
        .collect();
    let paths = files.iter().map(|&(rel_path, _, _)| rel_path);
    let roots = resolve_python_roots(paths, config, &by_path, probe, &mut BTreeSet::new());
    let places = files.iter().map(|&(rel_path, file, _)| (rel_path, file));
    let project = PythonProject {
        modules: PythonModules::new(places, roots),
        exports: files
            .iter()
            .map(|&(_, file, imports)| (file, &*imports.exports))
            .collect(),
    };
    *scanned = project.modules.own.clone();
    let follow = |&(_, file, imports): &(&str, FileId, &PythonImports)| {
        let found = project.follow_file(file, imports);
        (file, found.finish(LanguageId::Python, rules_that_tell))
    };
    match pool {
        Some(pool) => pool.install(|| files.par_iter().map(follow).collect()),
        None => files.iter().map(follow).collect(),
    }
}

struct PythonProject<'a> {
    modules: PythonModules,
    exports: FxHashMap<FileId, &'a PythonExports>,
}

/// How many steps one name is followed.
const MAX_STEPS: usize = 32;

/// How many `import *` are looked at on these steps to see whether they bring the name.
const MAX_ASKED: usize = 32 * MAX_STEPS;

impl PythonProject<'_> {
    fn follow_file(&self, file: FileId, imports: &PythonImports) -> Following {
        let mut found = Following::default();
        for (meaning, used) in &imports.uses {
            for attributes in used {
                // The longest name, then what each attribute is read from.
                let mut attributes = &**attributes;
                loop {
                    let differs = self.follow_name(file, meaning, attributes, &mut found);
                    // If the project says nothing about it, nor does it about what it is read
                    // from.
                    if !differs || attributes.is_empty() {
                        break;
                    }
                    attributes = attributes.rfind('.').map_or("", |dot| &attributes[..dot]);
                }
            }
        }
        found
    }

    fn follow_name(
        &self,
        file: FileId,
        meaning: &Meaning,
        attributes: &str,
        found: &mut Following,
    ) -> bool {
        let alone = meaning.names_alone(attributes, python_names::name_alone);
        let in_project = self.names(file, meaning, attributes, &mut found.exceeded);
        found.add(meaning, attributes, alone, in_project)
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
        let mut asked = 0;
        let mut pending = vec![Step {
            file,
            meaning: meaning.clone(),
            attributes: attributes.into(),
            certain: true,
            or_own: false,
            name: None,
        }];
        while let Some(step) = pending.pop() {
            if seen.contains(&step) {
                continue;
            }
            if seen.len() == MAX_STEPS {
                *exceeded = true;
                break;
            }
            let chosen = self.choose(&step, &mut asked);
            if let Some(at) = step.name.filter(|_| !chosen.is_empty()) {
                let name: &mut FullName = &mut names[at];
                name.passed_on = true;
            }
            for (import, certain, or_own) in chosen {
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
        *exceeded |= asked > MAX_ASKED;
        names
    }

    /// Which imports of a name count: the last `*` whose module has it replaces what came
    /// before if every way goes through it, and one that is not known only counts if nothing else
    /// binds the name.
    fn choose(&self, step: &Step, asked: &mut usize) -> Vec<(Import, bool, bool)> {
        let meaning = &step.meaning;
        let mut brings = |import: &Import| {
            let name = import.path.split('.').next().unwrap_or("");
            self.star_brings(step.file, &import.module, name, asked)
        };
        let stars = meaning.imports.iter().filter(|import| import.is_star());
        let (mut bringing, mut unknown): (Vec<&Import>, Vec<&Import>) = Default::default();
        let on_every_way = stars_that_count(stars, |star| {
            let answer = brings(star);
            match answer {
                Exported::Yes => bringing.push(star),
                Exported::Perhaps => unknown.push(star),
                Exported::No => {}
            }
            answer == Exported::Yes
        });
        let replaced = meaning.replaced && on_every_way;
        let explicit = meaning.imports.iter().filter(|import| !import.is_star());
        let explicit = explicit.filter(|_| !replaced);
        let chosen: Vec<(&Import, bool)> = if bringing.is_empty() && !meaning.is_explicit() {
            let unknown = unknown.into_iter().rev();
            unknown.map(|import| (import, false)).collect()
        } else {
            let known = explicit.chain(bringing);
            known.map(|import| (import, true)).collect()
        };
        let own = meaning.own && !replaced;
        let chosen = chosen.into_iter().map(|(import, certain)| {
            let import = import.with(&step.attributes);
            (import, step.certain && certain, step.or_own || own)
        });
        chosen.collect()
    }

    /// The full name of a module written in an import statement, and the module if the project has
    /// it. `None` if its dots lead out of what is scanned.
    fn module(&self, file: FileId, module: &str) -> Option<(String, Option<PythonModule>)> {
        let written = module.trim_start_matches('.');
        match module.len() - written.len() {
            0 => Some((written.to_string(), self.modules.find(file, written))),
            level => self.modules.relative(file, level, written),
        }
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
        let Some((name, mut module)) = self.module(file, &import.module) else {
            let name = python_names::name_alone(import);
            return names.extend(name.map(|name| FullName { or_own, ..name }));
        };
        let text = join(&name, &import.path);
        let mut at = names.iter().position(|name| name.text == text);
        if let Some(at) = at {
            names[at].certain |= certain;
            names[at].or_own |= or_own;
        } else if certain || !import.path.starts_with('_') {
            at = Some(names.len());
            names.push(FullName {
                certain,
                or_own,
                ..FullName::sure(text)
            });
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
            let meaning = match exports.imported.get(attribute) {
                Some(meaning) => meaning.clone(),
                None if exports.defined.contains(attribute) => return,
                None if inner.is_some() => {
                    (module, rest) = (inner, after);
                    continue;
                }
                None => Meaning {
                    imports: exports
                        .stars
                        .iter()
                        .map(|star| Import {
                            path: attribute.into(),
                            ..star.clone()
                        })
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
                name: at,
            });
            return;
        }
    }

    /// Whether `from module import *` in `file` brings `name`. `asked` counts the `import *`
    /// that are looked at.
    fn star_brings(&self, file: FileId, module: &str, name: &str, asked: &mut usize) -> Exported {
        let mut found = Exported::No;
        let mut seen = FxHashSet::default();
        let mut pending = vec![(file, module)];
        while let Some((file, module)) = pending.pop() {
            *asked += 1;
            if *asked > MAX_ASKED {
                return Exported::Perhaps;
            }
            let module = self.module(file, module).and_then(|(_, found)| found);
            // Modules that a folder without an `__init__.py` holds are not taken from it, but it
            // may stand for a package elsewhere.
            let Some(source) = module.and_then(|module| module.file) else {
                found = Exported::Perhaps;
                continue;
            };
            let exports = self.exports[&source];
            match exports.has(name) {
                Some(Exported::Yes) => return Exported::Yes,
                Some(known) => found = found.max(known),
                // Modules that import `*` from each other add nothing the second time.
                None if seen.insert(source) => {
                    let stars = exports.stars.iter();
                    pending.extend(stars.map(|star| (source, &*star.module)));
                }
                None => {}
            }
        }
        found
    }
}

impl PythonExports {
    /// Whether `from m import *` takes `name` from this module. `None` if that depends on what the
    /// module takes that way itself.
    pub(crate) fn has(&self, name: &str) -> Option<Exported> {
        let is_bound = || {
            let imported = self.imported.get(name);
            imported.is_some_and(Meaning::is_explicit) || self.defined.contains(name)
        };
        match &self.all {
            DunderAll::Listed(names) => Some(match names.iter().any(|listed| **listed == *name) {
                true => Exported::Yes,
                false => Exported::No,
            }),
            DunderAll::Unknown => Some(Exported::Perhaps),
            DunderAll::Missing if name.starts_with('_') || self.deleted.contains(name) => {
                Some(Exported::No)
            }
            DunderAll::Missing => is_bound().then_some(Exported::Yes),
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
    /// The place of its name in this file among those found.
    name: Option<usize>,
}

/// Whether a module has a name that `import *` takes.
#[derive(Copy, Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Exported {
    No,
    Perhaps,
    Yes,
}
