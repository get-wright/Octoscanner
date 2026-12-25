//! Follows a name in a Python file to the functions and classes it may stand for in the project.

use crate::names::{Exported, Import, Meaning, stars_that_count};
use crate::python_index::ClassId;
use crate::python_modules::{PythonModule, PythonModules};
use crate::python_names::PythonExports;
use octo_core::{FileId, FuncId, IncompleteSiteKey, SymbolId};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;
use std::sync::Arc;

/// A dotted name in a file, `a.b.f`, and what `a` may be at its place.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DottedName {
    pub text: String,
    /// What imports make of `a`, if any may.
    pub(crate) meaning: Option<Arc<Meaning>>,
    /// What `a` is otherwise.
    pub(crate) other: Other,
    /// Whether it may be that, and not only what imports and assignments say.
    pub(crate) is_own: bool,
    /// The other names that assignments give `a` as its value, each with the attributes. They have
    /// no values themselves.
    pub(crate) values: Vec<DottedName>,
    /// `a`, if it is a variable of the file.
    pub(crate) object: Option<SymbolId>,
    /// Whether it is written as `staticmethod(a.b.f)`.
    pub(crate) is_static: bool,
}

/// What a name may be that is not an import.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Other {
    /// A name of the module.
    Module,
    /// A variable of a function, or a value without a name. The module knows nothing about it.
    Local,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Origin {
    Import,
    Other(Other),
}

/// One thing a [`DottedName`] may stand for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Lead {
    /// The name as written where it was found.
    pub(crate) text: String,
    /// The variable that the name starts with.
    pub(crate) object: Option<SymbolId>,
    pub(crate) origin: Origin,
    /// `None` if the project does not have it.
    pub(crate) target: Option<ResolvedEntity>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ResolvedEntity {
    Func(FuncId),
    /// A variable that holds a lambda, and whether it can hold nothing else.
    Lambda(FuncId, bool),
    /// A function that belongs to the class of the object it is read from.
    Method(FuncId),
    Class(ClassId),
    /// What is read from a class.
    ClassAttribute(ClassId, String),
    Module,
    /// Dynamic attribute on a module with PEP 562 `__getattr__`.
    ModuleGetAttr,
    /// Dynamic reflection target (`getattr`, `importlib.import_module`, etc.).
    DynamicReflection,
}

/// What a module has under its names.
#[derive(Clone, Debug, Default)]
pub(crate) struct ModuleNames {
    pub(crate) imports: Arc<PythonExports>,
    pub(crate) funcs: BTreeMap<String, FuncId>,
    pub(crate) classes: BTreeMap<String, ClassId>,
    /// Variables that hold a lambda, and whether they can hold nothing else.
    pub(crate) lambdas: BTreeMap<String, (FuncId, bool)>,
    /// Variables that assignments make another name for something.
    pub(crate) aliases: BTreeMap<String, DottedName>,
    pub(crate) has_getattr: bool,
}

pub(crate) struct PyResolver<'a> {
    pub(crate) modules: &'a PythonModules,
    pub(crate) names: &'a FxHashMap<FileId, ModuleNames>,
    /// Modules that were looked for and are not in the project.
    pub(crate) missing: &'a mut FxHashSet<String>,
    pub(crate) incomplete: &'a mut FxHashSet<IncompleteSiteKey>,
    pub(crate) known: BTreeMap<(FileId, DottedName), Vec<Lead>>,
}

/// Where a name leads: to something, or to nothing the project has. Empty if there is no such name.
type Found = Vec<Option<ResolvedEntity>>;

fn split_first(path: &str) -> (&str, &str) {
    path.split_once('.').unwrap_or((path, ""))
}

/// What was looked up on the way from a name to what it stands for.
#[derive(Default)]
struct Way {
    /// What has not been found yet leads nowhere: it is a circle.
    known: FxHashMap<(Step, FileId, String), (Found, bool)>,
    depth: u32,
}

#[derive(Copy, Clone, Eq, Hash, PartialEq)]
enum Step {
    Export,
    Alias,
}

const MAX_DEPTH: u32 = 32;

/// As many as rules follow, which report a name with more.
const MAX_STEPS: usize = 1024;

impl Way {
    /// Goes one step further with `next`, which also tells whether the name surely exists.
    fn step(
        &mut self,
        step: Step,
        file: FileId,
        path: &str,
        next: impl FnOnce(&mut Self) -> (Found, bool),
    ) -> (Found, bool) {
        let key = (step, file, path.to_string());
        if let Some(found) = self.known.get(&key) {
            return found.clone();
        }
        if self.depth == MAX_DEPTH || self.known.len() == MAX_STEPS {
            return (vec![None], false);
        }
        self.known.insert(key.clone(), (Found::new(), false));
        self.depth += 1;
        let (targets, is_sure) = next(self);
        let mut found = Found::new();
        for target in targets {
            if !found.contains(&target) {
                found.push(target);
            }
        }
        self.depth -= 1;
        self.known.insert(key, (found.clone(), is_sure));
        (found, is_sure)
    }
}

impl<'a> PyResolver<'a> {
    /// Everything `name` may stand for in `file`; at least one.
    pub(crate) fn leads(&mut self, file: FileId, name: &DottedName) -> Vec<Lead> {
        // Many calls have the same name.
        let key = (file, name.clone());
        if let Some(known) = self.known.get(&key) {
            return known.clone();
        }
        let mut leads: Vec<Lead> = Vec::new();
        for lead in self.follow(file, name, &mut Way::default()) {
            if !leads.contains(&lead) {
                leads.push(lead);
            }
        }
        // Within the file, `nesting` knows better which variable is meant and what it may hold.
        if self.names[&file].lambdas.contains_key(&name.text) {
            leads.retain(|lead| lead.origin == Origin::Import || lead.text != name.text);
        }
        if leads.is_empty() {
            leads.push(Lead {
                text: name.text.clone(),
                object: name.object,
                origin: Origin::Other(name.other),
                target: None,
            });
        }
        self.known.insert(key, leads.clone());
        leads
    }

    fn follow(&mut self, file: FileId, name: &DottedName, way: &mut Way) -> Vec<Lead> {
        let own = |resolver: &mut Self, way: &mut Way| resolver.own(file, name, way);
        match &name.meaning {
            Some(meaning) => self.meant(file, &name.text, meaning, name.other, own, way),
            None => own(self, way),
        }
    }

    /// What `name` leads to by what the file itself binds it to.
    fn own(&mut self, file: FileId, name: &DottedName, way: &mut Way) -> Vec<Lead> {
        let values = name.values.iter();
        let mut leads: Vec<Lead> = values
            .flat_map(|value| self.follow(file, value, way))
            .collect();
        if !name.text.contains('.') {
            // `make = A.make` may be a class method, which gets the class as well.
            for at in 0..leads.len() {
                if let Some(ResolvedEntity::ClassAttribute(..)) = leads[at].target {
                    let target = None;
                    leads.push(Lead {
                        target,
                        ..leads[at].clone()
                    });
                }
            }
        }
        if name.is_own {
            let mut found = match name.other {
                Other::Module => self.defined(file, &name.text),
                Other::Local => Found::new(),
            };
            if found.is_empty() {
                found.push(None);
            }
            leads.extend(found.into_iter().map(|target| Lead {
                text: name.text.clone(),
                object: name.object,
                origin: Origin::Other(name.other),
                target,
            }));
        }
        leads
    }

    /// Where `path` in `file` leads if this is what its first name means; imports come last. `own`
    /// finds what the file itself has under the name.
    fn meant(
        &mut self,
        file: FileId,
        path: &str,
        meaning: &Meaning,
        other: Other,
        own: impl FnOnce(&mut Self, &mut Way) -> Vec<Lead>,
        way: &mut Way,
    ) -> Vec<Lead> {
        let (_, attributes) = split_first(path);
        let (of_stars, is_on_every_way) = self.brought(file, path, &meaning.imports, way);
        let with_origin = |origin| move |target| Lead::new(path, origin, target);
        let mut leads = Vec::new();
        if !(meaning.replaced && is_on_every_way) {
            if meaning.own {
                leads = own(self, way);
            }
            for import in meaning.imports.iter().filter(|import| !import.is_star()) {
                let imported = self.imported(file, import, attributes, &meaning.loaded, way);
                let imported = imported.into_iter();
                leads.extend(imported.map(with_origin(Origin::Import)));
            }
        }
        leads.extend(of_stars.into_iter().map(with_origin(Origin::Other(other))));
        leads
    }

    /// `path` in `file`, whose first name the file binds to something of its own at its end.
    fn bound(&mut self, file: FileId, path: &str, way: &mut Way) -> Found {
        let (name, attributes) = split_first(path);
        let Some(alias) = self.names[&file].aliases.get(name) else {
            return self.defined(file, path);
        };
        let alias = alias.with(attributes);
        let (found, _) = way.step(Step::Alias, file, path, |way| {
            let leads = self.follow(file, &alias, way).into_iter();
            (leads.map(|lead| lead.target).collect(), true)
        });
        found
    }

    /// `path` in `file`, whose first name the file binds with `def`, `class` or a lambda.
    fn defined(&self, file: FileId, path: &str) -> Found {
        let (name, attributes) = split_first(path);
        let module = &self.names[&file];
        let only = |entity| match attributes {
            "" => vec![Some(entity)],
            _ => vec![None],
        };
        if let Some(&func) = module.funcs.get(name) {
            return only(ResolvedEntity::Func(func));
        }
        if let Some(&class) = module.classes.get(name) {
            return match attributes {
                "" => only(ResolvedEntity::Class(class)),
                _ if attributes.contains('.') => vec![None],
                _ => vec![Some(ResolvedEntity::ClassAttribute(
                    class,
                    attributes.into(),
                ))],
            };
        }
        if let Some(&(lambda, is_only)) = module.lambdas.get(name) {
            return only(ResolvedEntity::Lambda(lambda, is_only));
        }
        Found::new()
    }

    /// `path` as the `*` imports among `imports` bring it, and whether one does on every way.
    fn brought(
        &mut self,
        file: FileId,
        path: &str,
        imports: &[Import],
        way: &mut Way,
    ) -> (Found, bool) {
        let (name, _) = split_first(path);
        let stars = imports.iter().filter(|import| import.is_star());
        let mut found = Found::new();
        let is_on_every_way = stars_that_count(stars, |star| {
            let module = self.imported_module(file, &star.module);
            let Some(source) = module.and_then(|module| module.file) else {
                return false;
            };
            let has_name = self.names[&source].imports.has(name);
            if has_name == Some(Exported::No) {
                return false;
            }
            let (of_star, is_sure) = self.exported(source, path, way);
            let is_known = of_star.iter().any(Option::is_some);
            found.extend(of_star);
            is_known && is_sure && has_name != Some(Exported::Perhaps)
        });
        (found, is_on_every_way)
    }

    /// `path` of the package that `import` in `file` binds, if it leads through a module that has
    /// been `loaded`. Python makes a module a name of its package when it is imported for the first
    /// time, which may be before or after the package binds the name itself.
    fn loaded(
        &mut self,
        file: FileId,
        import: &Import,
        path: &str,
        loaded: &[Box<str>],
        way: &mut Way,
    ) -> Option<Found> {
        let full = format!("{}.{path}.", import.module);
        let inside = loaded.iter().map(|name| &**name).filter(|name| {
            let rest = full.strip_prefix(name);
            rest.is_some_and(|rest| rest.starts_with('.'))
        });
        let name = inside.max_by_key(|name| name.len())?;
        let (package, attribute) = name.rsplit_once('.')?;
        let package = self.imported_module(file, package)?.file?;
        let module = self.imported_module(file, name)?;
        // In the package `a`, `from .b import b` imports `a.b` just before it binds the name.
        if let Some(own) = self.names[&package].imports.imported.get(attribute)
            && !own.own
            && own.imports.iter().all(|import| {
                let source = self.imported_module(package, &import.module);
                source.is_some_and(|source| source == module)
            })
        {
            return None;
        }
        Some(self.in_module(module, full[name.len()..].trim_matches('.'), way))
    }

    /// `attributes` of what `import` in `file` binds. `loaded` is that of the [`Meaning`].
    fn imported(
        &mut self,
        file: FileId,
        import: &Import,
        attributes: &str,
        loaded: &[Box<str>],
        way: &mut Way,
    ) -> Found {
        if split_first(&import.module).0 == "importlib" {
            return vec![Some(ResolvedEntity::DynamicReflection)];
        }
        let path = import.with(attributes).path;
        if let Some(mut found) = self.loaded(file, import, &path, loaded, way) {
            found.extend(self.imported(file, import, attributes, &[], way));
            return found;
        }
        let found = match self.imported_module(file, &import.module) {
            Some(module) => self.in_module(module, &path, way),
            None => vec![None],
        };
        if found.iter().any(Option::is_some) || !import.path.is_empty() || path.is_empty() {
            return found;
        }
        // `import a.b` binds `a`, which may be a folder in several projects. One may have `a.b`.
        let dots = path.rmatch_indices('.').map(|(dot, _)| dot);
        let mut ends = [path.len()].into_iter().chain(dots);
        let longer = ends.find_map(|end| {
            let name = format!("{}.{}", import.module, &path[..end]);
            Some((self.modules.find_likely(file, &name)?, end))
        });
        match longer {
            Some((module, end)) => {
                let attributes = path[end..].trim_start_matches('.');
                self.in_module(module, attributes, way)
            }
            None => found,
        }
    }

    /// The module that an import in `file` names.
    fn imported_module(&mut self, file: FileId, module: &str) -> Option<PythonModule> {
        let written = module.trim_start_matches('.');
        let (name, found) = match module.len() - written.len() {
            0 => (written.to_string(), self.modules.find_likely(file, written)),
            level => self.modules.relative(file, level, written)?,
        };
        if found.is_none() {
            self.missing.insert(name);
        }
        found
    }

    /// `module.path`. What the module has under a name comes before a module in it.
    fn in_module(&mut self, module: PythonModule, path: &str, way: &mut Way) -> Found {
        if path.is_empty() {
            return vec![module.file.map(|_| ResolvedEntity::Module)];
        }
        let mut found = match module.file {
            Some(file) => self.exported(file, path, way).0,
            None => Found::new(),
        };
        if found.iter().any(Option::is_some) {
            return found;
        }
        let (name, attributes) = split_first(path);
        if let Some(child) = self.modules.child(&module, name) {
            return self.in_module(child, attributes, way);
        }
        let has_getattr = |file| self.names[&file].has_getattr;
        if module.file.is_some_and(has_getattr) {
            return vec![Some(ResolvedEntity::ModuleGetAttr)];
        }
        if found.is_empty() {
            found.push(None);
        }
        found
    }

    /// `path` read from the module in `file`, and whether the module surely has the name; nothing if
    /// it does not have it.
    fn exported(&mut self, file: FileId, path: &str, way: &mut Way) -> (Found, bool) {
        way.step(Step::Export, file, path, |way| {
            let (name, _) = split_first(path);
            let exports = &self.names[&file].imports;
            let is_sure = !exports.in_branch.contains(name);
            if let Some(meaning) = exports.imported.get(name) {
                let own = |resolver: &mut Self, way: &mut Way| {
                    let found = resolver.bound(file, path, way).into_iter();
                    let origin = Origin::Other(Other::Module);
                    found.map(|to| Lead::new(path, origin, to)).collect()
                };
                let leads = self.meant(file, path, meaning, Other::Module, own, way);
                return (leads.into_iter().map(|lead| lead.target).collect(), is_sure);
            }
            if exports.defined.contains(name) {
                return (self.bound(file, path, way), is_sure);
            }
            if exports.deleted.contains(name) {
                return (Found::new(), false);
            }
            let (found, is_on_every_way) = self.brought(file, path, &exports.stars, way);
            (found, is_sure && is_on_every_way && !exports.star_in_branch)
        })
    }
}

impl Lead {
    pub(crate) fn new(text: &str, origin: Origin, target: Option<ResolvedEntity>) -> Self {
        Self {
            text: text.to_string(),
            object: None,
            origin,
            target,
        }
    }
}

impl DottedName {
    /// `self.attributes`.
    pub(crate) fn with(&self, attributes: &str) -> Self {
        if attributes.is_empty() {
            return self.clone();
        }
        let values = self.values.iter().map(|value| value.with(attributes));
        Self {
            text: format!("{}.{attributes}", self.text),
            values: values.collect(),
            ..self.clone()
        }
    }
}
