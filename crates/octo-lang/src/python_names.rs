//! What a Python name means where it is used, according to the imports and assignments that
//! reach it.
//!
//! Python decides per scope: a name bound anywhere in a function is local to it. Within a scope
//! the statements are followed in order, so `f = None` after `from a import f` ends the import,
//! while an import in one branch leaves a name that may be either. A function body runs later:
//! it sees the module as it is in the end, and every value the functions around it ever give a
//! name. One that a call may have run while the module loads also gets, beside that, what a name
//! of the module was before a statement replaced it.
//!
//! The same walk finds where a parameter may still have the default value it is defined with. An
//! inner function cannot find that where it was replaced before the function was created.

use crate::ParseLimits;
use crate::chain::subtree;
use crate::names::{
    Held, Import, ImportFacts, ImportTargets, Meaning, Meanings, OfClass, OlderName, ResolvedNames,
    Star,
};
use crate::python_cfg::{assigns, is_annotation, is_filled_literal};
use crate::python_index::{
    PyImport, dotted_expr_name, import_statement, imported_names, named_defaults,
};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ClauseKind, ContainerKind, FullName,
    ImportedNamesBuilder, JumpKind, LiteralKind, NormalizedAst, string_literal_parts,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

/// What a module makes available and uses of others, without positions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PythonImports {
    /// What the names in it were found to mean, each with the attributes read from it.
    pub(crate) uses: BTreeMap<Arc<Meaning>, BTreeSet<Box<str>>>,
    pub(crate) exports: Arc<PythonExports>,
}

/// The names a module has at its top level.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PythonExports {
    /// Names bound by an import, with everything they may be.
    pub(crate) imported: BTreeMap<Box<str>, Meaning>,
    /// What each `from m import *` may bring, in order.
    pub(crate) stars: Vec<Import>,
    /// The names bound in another way.
    pub(crate) defined: BTreeSet<Box<str>>,
    /// Those that a `del` took away again after an `import *`.
    pub(crate) deleted: BTreeSet<Box<str>>,
    /// The names that no statement outside of a branch binds, or that one in a branch may delete.
    /// The module may not have them.
    pub(crate) in_branch: BTreeSet<Box<str>>,
    /// Whether an `import *` is in a branch.
    pub(crate) star_in_branch: bool,
    pub(crate) all: DunderAll,
}

/// `__all__`, which lists what `from m import *` takes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum DunderAll {
    #[default]
    Missing,
    Listed(Vec<Box<str>>),
    /// Built in a way that is not followed.
    Unknown,
}

/// What a name may be at one place. No bits, or only [`MISSING`]: not bound.
#[derive(Copy, Clone, Default, Eq, PartialEq)]
struct Values {
    /// [`OTHER`], [`LAST`], [`MISSING`], and bit `n + 1` for import number `n` of the name.
    named: u64,
    /// Bit `n` for `import *` number `n`, which may bring the name.
    stars: u64,
    /// Those of `stars` that count as [`Star::Either`] and as [`Star::Maybe`].
    either: u64,
    maybe: u64,
    /// Bit `n` for value number `n` of the name, see [`Tracked::values`].
    held: u64,
}

/// Bound to something other than an import.
const OTHER: u64 = 1;
/// On some way here, what binds the name comes after every `*`, which would replace it.
const LAST: u64 = 1 << 63;
/// On some way here, the body of the class has not bound it.
const MISSING: u64 = 1 << 62;
const MAX_IMPORTS: usize = 61;
const MAX_STARS: usize = 64;
const MAX_VALUES: usize = 64;

impl Values {
    fn named(bits: u64) -> Self {
        Self {
            named: bits | LAST,
            ..Self::default()
        }
    }

    fn is_bound(self) -> bool {
        self != Self::default()
    }

    /// What a name is before the body of a class binds it.
    fn missing() -> Self {
        Self {
            named: MISSING,
            ..Self::default()
        }
    }

    /// What it may be if it is bound.
    fn bound(self) -> Self {
        Self {
            named: self.named & !MISSING,
            ..self
        }
    }

    /// What it may be here or there.
    fn or(self, other: Self) -> Self {
        Self {
            named: self.named | other.named,
            stars: self.stars | other.stars,
            either: self.either | other.either,
            maybe: self.maybe | other.maybe,
            held: self.held | other.held,
        }
    }

    /// What it may be where two ways meet.
    fn join(self, other: Self) -> Self {
        let mut both = self.or(other);
        let (here, there) = (self.stars & !other.stars, other.stars & !self.stars);
        if here != 0 && there != 0 {
            both.either |= here | there;
        } else if self.stars != 0 && other.stars != 0 {
            both.maybe |= here | there;
        }
        both
    }

    /// What it is of `self` that it may be in `other`.
    fn keep(self, other: Self) -> Self {
        let depends = (self.either | self.maybe) & (other.either | other.maybe);
        let maybe = self.maybe & other.maybe;
        Self {
            named: self.named & other.named,
            stars: self.stars & other.stars,
            either: depends & !maybe,
            maybe,
            held: self.held & other.held,
        }
    }

    /// What it may be after an `import *`. The module may not have the name, which then stays
    /// what it was.
    fn after_star(self, star: u64) -> Self {
        // A way on which something else is last goes past the earlier ones.
        let past = if self.named & LAST == 0 {
            0
        } else {
            self.stars
        };
        Self {
            named: self.named & !LAST,
            stars: self.stars | star,
            either: self.either & !star,
            maybe: (self.maybe | past) & !star,
            held: self.held,
        }
    }

    /// What it is if it may also still be what it was `before`: of that, only the values are added.
    /// Anything else makes it something unknown as well, as an import would hide more.
    fn or_values(self, before: Self) -> Self {
        if !self.is_own() {
            return self;
        }
        let is_more = before.bound().named & !self.named != 0 || before.stars & !self.stars != 0;
        Self {
            named: self.named | before.named & MISSING | if is_more { OTHER } else { 0 },
            held: self.held | before.held,
            ..self
        }
    }

    /// Whether it may be something that no import binds.
    fn is_own(self) -> bool {
        self.named & OTHER != 0 || self.held != 0
    }
}

/// What a binding does.
#[derive(Copy, Clone)]
enum Change {
    /// It gives this name a value.
    Name(usize, Values),
    /// An `import *` may give any name one.
    Star(u64),
}

struct Tracked {
    name: Box<str>,
    /// For the package `a`, the numbers of its modules `a.b`, which are tracked like names.
    modules: Vec<usize>,
    /// Those that name it, in the order of the file.
    imports: Vec<Import>,
    /// The values that assignments in the module and in the current function give it. The numbers
    /// of those in a function are used again for the next one.
    values: Vec<AstNodeId>,
    /// Those that are default values of parameters, as bits. Nothing gives a default value back.
    defaults: u64,
}

#[derive(Clone)]
enum Binding<'a> {
    Other(&'a str),
    /// A name that an assignment gives a value written as a name.
    Value(&'a str, Rc<Held>),
    /// A parameter with a default value that is a name. Of `def f(name=name)`, what the name may be
    /// where that is written.
    Default(&'a str, AstNodeId, Values),
    Import(Rc<str>, Import),
    Star(Arc<str>, AstNodeId),
    /// The import system gives the package `a` its module `a.b`.
    Module(Rc<str>),
}

impl Binding<'_> {
    fn name(&self) -> Option<&str> {
        match self {
            Self::Other(name) | Self::Value(name, _) | Self::Default(name, ..) => Some(name),
            Self::Import(name, _) | Self::Module(name) => Some(name),
            Self::Star(..) => None,
        }
    }
}

/// What a name of the module was until a statement replaced it.
struct Older {
    /// How many functions of `later` a call may have run by then.
    functions: usize,
    was: Values,
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum ScopeKind {
    Module,
    Class,
    Function,
    Comprehension,
}

/// What each name may be at one place.
#[derive(Clone, Default)]
struct State {
    /// Those that something has named. Branches share them until one names something.
    named: Rc<BTreeMap<usize, Values>>,
    /// All others, which only an `import *` may bring.
    others: Values,
}

impl State {
    /// Whether nothing is bound, as where the code cannot be reached.
    fn is_empty(&self) -> bool {
        self.named.is_empty() && !self.others.is_bound()
    }

    fn get(&self, at: usize) -> Values {
        self.named.get(&at).copied().unwrap_or(self.others)
    }

    fn set(&mut self, at: usize, value: Values) {
        Rc::make_mut(&mut self.named).insert(at, value);
    }

    /// Makes of each name it concerns what `merge` says of its values before and after.
    fn change(&mut self, change: Change, merge: impl Fn(Values, Values) -> Values) {
        match change {
            Change::Name(at, value) => self.set(at, merge(self.get(at), value)),
            Change::Star(star) => {
                let named = Rc::make_mut(&mut self.named).values_mut();
                for value in named.chain([&mut self.others]) {
                    *value = merge(*value, value.after_star(star));
                }
            }
        }
    }

    fn merge(&mut self, other: &State, merge: impl Fn(Values, Values) -> Values) {
        let named = Rc::make_mut(&mut self.named);
        for &at in other.named.keys() {
            named.entry(at).or_insert(self.others);
        }
        for (&at, value) in named {
            *value = merge(*value, other.get(at));
        }
        self.others = merge(self.others, other.others);
    }

    /// Leaves out what the names cannot be in `other`.
    fn keep(&mut self, other: &State) {
        self.merge(other, Values::keep);
    }

    /// Adds what the names may be on another way to the same place.
    fn join(&mut self, other: &State) {
        let is_same = Rc::ptr_eq(&self.named, &other.named) && self.others == other.others;
        if self.is_empty() {
            self.clone_from(other);
        } else if !is_same && !other.is_empty() {
            self.merge(other, Values::join);
        }
    }
}

#[derive(Clone)]
struct Scope {
    kind: ScopeKind,
    /// The values at the current statement.
    now: State,
    /// Every value the scope ever gives each name.
    ever: State,
    /// Names that functions in it also assign, by `global` or `nonlocal`.
    shared: FxHashMap<usize, Shared>,
    /// Names from further out that only this function assigns, so it knows their values.
    controls: FxHashSet<usize>,
    /// Names it declares `global`, which they are in the functions in it as well.
    globals: FxHashSet<usize>,
}

#[derive(Copy, Clone)]
struct Shared {
    /// What the functions make of the name.
    values: Values,
    /// The body of the function if only one does.
    only: Option<AstNodeId>,
}

/// What makes a function get something else than the object it is read from.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum Wrapper {
    /// `staticmethod(f)`: nothing.
    Static,
    /// `classmethod(f)`: the class.
    Class,
}

/// The `f` of `staticmethod(f)` or `classmethod(f)`, which is that function.
pub(crate) fn wrapped_function(
    ast: &NormalizedAst,
    value: AstNodeId,
) -> Option<(Wrapper, AstNodeId)> {
    let &[callee, function] = ast.child_ids(value) else {
        return None;
    };
    let wrapper = match ast.node_text(callee) {
        "staticmethod" => Wrapper::Static,
        "classmethod" => Wrapper::Class,
        _ => return None,
    };
    let is_call = ast.node(value).kind == AstNodeKind::Call;
    let is_name = dotted_expr_name(ast, function).is_some();
    (is_call && is_name).then_some((wrapper, function))
}

/// The class in whose body `value` is written, and not in a function there.
pub(crate) fn class_of_body(ast: &NormalizedAst, value: AstNodeId) -> Option<AstNodeId> {
    let mut around = ast.node(value).parent;
    while let Some(id) = around {
        match ast.node(id).kind {
            AstNodeKind::ClassDef => return Some(id),
            AstNodeKind::FunctionDef | AstNodeKind::Lambda => return None,
            _ => around = ast.node(id).parent,
        }
    }
    None
}

fn is_none(ast: &NormalizedAst, value: AstNodeId) -> bool {
    ast.node_text(value) == "None"
}

/// The place of `item` in a list of what is known, where it is added if it is new and `max` allows.
fn place<T: Clone + PartialEq>(known: &mut Vec<T>, item: &T, max: usize) -> Option<usize> {
    let at = known.iter().position(|known| known == item);
    at.or_else(|| {
        let at = known.len();
        (at < max).then(|| known.push(item.clone()))?;
        Some(at)
    })
}

/// A function body, its parameters and the scopes between it and the module.
struct Later<'a> {
    body: Vec<AstNodeId>,
    parameters: Vec<Binding<'a>>,
    around: Vec<Scope>,
}

struct Resolver<'a> {
    ast: &'a NormalizedAst,
    targets: &'a ImportTargets,
    limits: &'a ParseLimits<'a>,
    index: FxHashMap<Box<str>, usize>,
    tracked: Vec<Tracked>,
    /// The names that got a number for a value in the current function, once for each.
    numbered: Vec<usize>,
    /// Each `import *` and its module, in the order of the file. The last one that has a name
    /// counts, also if an earlier one is for the same module.
    stars: Vec<(AstNodeId, Arc<str>)>,
    /// What each import statement binds.
    statements: FxHashMap<AstNodeId, Rc<[Binding<'a>]>>,
    scopes: Vec<Scope>,
    /// Functions to follow when the module's own statements are done.
    later: Vec<Later<'a>>,
    /// While the module's own statements are followed, how many functions of `later` there were
    /// at its last call.
    functions_at_call: usize,
    /// What names of the module were until a statement replaced them after such a call, in the
    /// order of the statements. After the module, each has what all later ones have as well.
    older: FxHashMap<usize, Vec<Older>>,
    /// The function of `later` that is being followed.
    following: Option<usize>,
    names: ImportedNamesBuilder,
    uses: BTreeMap<Arc<Meaning>, BTreeSet<Box<str>>>,
    meanings: Meanings,
    /// Whether the file has a `global` or `nonlocal` statement at all.
    declares_outer: bool,
    /// A name has more imports than fit in [`Values`].
    exceeded: bool,
    steps: u32,
    interrupted: bool,
}

/// `None` if the time for the file ran out.
pub(crate) fn resolve(
    ast: &NormalizedAst,
    targets: &ImportTargets,
    limits: &ParseLimits<'_>,
) -> Option<ResolvedNames> {
    let mut resolver = Resolver {
        ast,
        targets,
        limits,
        index: FxHashMap::default(),
        tracked: Vec::new(),
        numbered: Vec::new(),
        stars: Vec::new(),
        statements: FxHashMap::default(),
        scopes: Vec::new(),
        later: Vec::new(),
        functions_at_call: 0,
        older: FxHashMap::default(),
        following: None,
        names: ImportedNamesBuilder::default(),
        uses: BTreeMap::new(),
        meanings: Meanings::default(),
        declares_outer: false,
        exceeded: false,
        steps: 0,
        interrupted: false,
    };
    resolver.track();
    let mut exports = PythonExports::default();
    let body = ast.child_ids(ast.root);
    resolver.define(body, &mut exports);
    if !resolver.tracked.is_empty() || !resolver.statements.is_empty() {
        resolver.enter(ScopeKind::Module, body, &[]);
        resolver.walk_all(body);
        let module = resolver.scope();
        if module.now.is_empty() {
            // It ends with a `raise`: another module may have imported it before that.
            module.now.clone_from(&module.ever);
        }
        resolver.export(&mut exports);
        resolver.numbered.clear();
        let names = 0..resolver.tracked.len();
        let held = names.filter_map(|at| resolver.held_as(at, resolver.lookup(at)));
        resolver.meanings.of_module = held.collect();
        for older in resolver.older.values_mut() {
            for next in (1..older.len()).rev() {
                older[next - 1].was = older[next - 1].was.join(older[next].was);
            }
        }
        for (number, function) in std::mem::take(&mut resolver.later).into_iter().enumerate() {
            resolver.scopes.truncate(1);
            resolver.following = Some(number);
            resolver.scopes.extend(function.around);
            resolver.walk_body(&function.body, &function.parameters);
            resolver.free_numbers(0);
        }
    }
    if resolver.interrupted {
        return None;
    }
    let uses = std::mem::take(&mut resolver.uses);
    let exports = Arc::new(exports);
    Some(ResolvedNames {
        names: resolver.names.finish(),
        facts: Some(ImportFacts::Python(PythonImports { uses, exports })),
        meanings: resolver.meanings,
        exceeded: resolver.exceeded,
    })
}

/// `a.b` and `b` if `node` is the `a` in it.
fn read_from(ast: &NormalizedAst, node: AstNodeId) -> Option<(AstNodeId, &str)> {
    let outer = ast.node(node).parent?;
    let is_attribute = ast.node(outer).kind == AstNodeKind::Attribute;
    match *ast.child_ids(outer) {
        [base, attribute] if is_attribute && base == node => {
            Some((outer, ast.node_text(attribute)))
        }
        _ => None,
    }
}

/// The name an import has if nothing is known about its module. `import *` only makes that a
/// guess, and none for a private name.
pub(crate) fn name_alone(import: &Import) -> Option<FullName> {
    // A relative import keeps its dots until its place in the project is known, so `$X.f(...)`
    // finds `f` and `pkg.m.f(...)` does not.
    let text = match (&*import.module, &*import.path) {
        // What `.f` is read from.
        (module, "") => module.strip_suffix('.').unwrap_or(module).to_string(),
        (module, path) if module.ends_with('.') => format!("{module}{path}"),
        (module, path) => format!("{module}.{path}"),
    };
    if !import.is_star() {
        return Some(FullName::sure(text));
    }
    (!import.path.starts_with('_')).then(|| FullName::guess(text))
}

/// The names an `import` statement binds.
fn import_bindings<'a>(ast: &NormalizedAst, statement: AstNodeId) -> Vec<Binding<'a>> {
    let bind = |import| match import {
        PyImport::Module { module, alias, .. } => {
            let first = module.split('.').next().unwrap_or(&module);
            let (name, module) = match &alias {
                Some(alias) => (alias.as_str(), module.as_str()),
                None => (first, first),
            };
            Binding::Import(name.into(), Import::module(module.into()))
        }
        PyImport::From {
            level,
            module,
            name,
            alias,
            ..
        } => {
            let module = Arc::from(".".repeat(level) + module.as_deref().unwrap_or(""));
            if name == "*" {
                return Binding::Star(module, statement);
            }
            let local = alias.as_deref().unwrap_or(&name);
            Binding::Import(local.into(), Import::name(module, name.as_str()))
        }
    };
    let imports = import_statement(ast, statement);
    let modules = imports.iter().flat_map(|import| {
        let (PyImport::Module { module, .. }
        | PyImport::From {
            level: 0,
            module: Some(module),
            ..
        }) = import
        else {
            return Vec::new();
        };
        let ends = module.match_indices('.').skip(1).map(|(end, _)| end);
        let ends = ends.chain(module.contains('.').then_some(module.len()));
        ends.map(|end| Binding::Module(module[..end].into()))
            .collect()
    });
    let modules: Vec<_> = modules.collect();
    imports.into_iter().map(bind).chain(modules).collect()
}

impl<'a> Resolver<'a> {
    /// Finds the names worth following: those an import binds, or every name if one is a `*`, and
    /// those that get a name as their value.
    fn track(&mut self) {
        let ast = self.ast;
        let mut star = false;
        let mut packages = FxHashMap::default();
        for (at, node) in ast.nodes.iter().enumerate() {
            match node.kind {
                AstNodeKind::Import => {
                    let id = AstNodeId(at as u32);
                    let bindings = import_bindings(ast, id);
                    for binding in &bindings {
                        match binding {
                            Binding::Import(name, import) => {
                                self.track_name(name);
                                if import.path.is_empty() {
                                    let module = Arc::clone(&import.module);
                                    let names: &mut FxHashSet<usize> =
                                        packages.entry(module).or_default();
                                    names.insert(self.index[&**name]);
                                }
                            }
                            Binding::Star(..) => star = true,
                            _ => {}
                        }
                    }
                    if !bindings.is_empty() {
                        self.statements.insert(id, bindings.into());
                    }
                }
                AstNodeKind::Parameters | AstNodeKind::Lambda => {
                    for (name, ..) in named_defaults(ast, AstNodeId(at as u32)) {
                        self.track_name(ast.node_text(name));
                    }
                }
                AstNodeKind::ClassDef => {
                    let id = AstNodeId(at as u32);
                    let mut names = Vec::new();
                    if let Some(&body) = ast.child_ids(id).last() {
                        self.bindings(body, &mut names);
                    }
                    for name in names.iter().filter_map(Binding::name) {
                        self.track_name(name);
                    }
                }
                AstNodeKind::ControlJump => {
                    self.declares_outer |= matches!(
                        node.detail,
                        AstNodeDetail::Jump(JumpKind::Global | JumpKind::Nonlocal)
                    );
                }
                AstNodeKind::Assign | AstNodeKind::NamedExpr | AstNodeKind::Loop => {
                    for binding in self.assigned(AstNodeId(at as u32)) {
                        if let Binding::Value(name, held) = &binding
                            && !held.values.iter().all(|&value| is_none(ast, value))
                        {
                            self.track_name(name);
                        }
                    }
                }
                _ => {}
            }
        }
        self.track_modules(&packages);
        if star {
            for node in &ast.nodes {
                if node.kind == AstNodeKind::Identifier {
                    self.track_name(ast.slice(node.span));
                }
            }
        }
    }

    /// Follows which modules of `packages` are imported. Each has the names it is imported by.
    fn track_modules(&mut self, packages: &FxHashMap<Arc<str>, FxHashSet<usize>>) {
        let statements = std::mem::take(&mut self.statements);
        for binding in statements.values().flat_map(|bindings| bindings.iter()) {
            let Binding::Module(module) = binding else {
                continue;
            };
            let ends = module.match_indices('.').map(|(end, _)| end);
            let around = ends.filter_map(|end| packages.get(&module[..end]));
            let names: Vec<usize> = around.flatten().copied().collect();
            if !names.is_empty() && !self.index.contains_key(&**module) {
                let at = self.tracked.len();
                self.track_name(module);
                for name in names {
                    self.tracked[name].modules.push(at);
                }
            }
        }
        self.statements = statements;
    }

    fn track_name(&mut self, name: &str) {
        if !self.index.contains_key(name) {
            self.index.insert(name.into(), self.tracked.len());
            self.tracked.push(Tracked {
                name: name.into(),
                modules: Vec::new(),
                imports: Vec::new(),
                values: Vec::new(),
                defaults: 0,
            });
        }
    }

    /// Whether to go on; asks the clock now and then.
    fn tick(&mut self) -> bool {
        self.steps = self.steps.wrapping_add(1);
        if self.steps.is_multiple_of(1024) {
            self.interrupted |= self.limits.interrupted();
        }
        !self.interrupted
    }

    /// What a binding does; `None` if its name is not followed.
    fn change(&mut self, binding: &Binding<'a>) -> Option<Change> {
        let at = binding.name().map(|name| self.index.get(name).copied());
        let change = match binding {
            Binding::Other(_) | Binding::Default(..) | Binding::Module(_) => {
                return Some(Change::Name(at??, Values::named(OTHER)));
            }
            Binding::Value(_, held) => {
                let at = at??;
                return Some(Change::Name(at, self.hold(at, held)));
            }
            Binding::Import(_, import) => {
                let at = at??;
                let number = place(&mut self.tracked[at].imports, import, MAX_IMPORTS);
                // One import too many is something else, and not what the name was before.
                self.exceeded |= number.is_none();
                Some(Change::Name(
                    at,
                    Values::named(number.map_or(OTHER, |number| 2 << number)),
                ))
            }
            Binding::Star(module, statement) => {
                let star = (*statement, Arc::clone(module));
                place(&mut self.stars, &star, MAX_STARS).map(|number| Change::Star(1 << number))
            }
        };
        self.exceeded |= change.is_none();
        change
    }

    /// Forgets the values that names got since `numbered` had this length.
    fn free_numbers(&mut self, since: usize) {
        for at in self.numbered.drain(since..) {
            let tracked = &mut self.tracked[at];
            tracked.values.pop();
            tracked.defaults &= !(1 << tracked.values.len());
        }
    }

    /// What it means for the name `at` to get one of these values.
    fn hold(&mut self, at: usize, held: &Held) -> Values {
        let mut values = Values::named(if held.other { OTHER } else { 0 });
        for &value in &held.values {
            let known = &mut self.tracked[at].values;
            let count = known.len();
            match place(known, &value, MAX_VALUES) {
                Some(number) => values.held |= 1 << number,
                None => values.named |= OTHER,
            }
            if self.tracked[at].values.len() > count {
                self.numbered.push(at);
            }
        }
        values
    }

    /// The values that the names bound by an assignment or a `for` may hold.
    fn assigned(&self, id: AstNodeId) -> Vec<Binding<'a>> {
        let ast = self.ast;
        let &[target, .., value] = ast.child_ids(id) else {
            return Vec::new();
        };
        let name = ast.node_text(target);
        let mut held = Held::default();
        match ast.node(id).kind {
            _ if ast.node(target).kind != AstNodeKind::Identifier || is_annotation(ast, value) => {
                held.other = true;
            }
            AstNodeKind::Loop => {
                let iterable = ast.child_ids(id)[1];
                held.other = !(self.is_for(id) && is_filled_literal(ast, iterable));
                if !held.other {
                    for &item in ast.child_ids(iterable) {
                        self.held(name, item, &mut held);
                    }
                }
            }
            _ => self.held(name, value, &mut held),
        }
        if !held.values.is_empty() {
            return vec![Binding::Value(name, Rc::new(held))];
        }
        let mut names = Vec::new();
        self.targets(Some(target), &mut names);
        names
    }

    /// The names among what `value` may be, if it is assigned to `name`.
    fn held(&self, name: &str, value: AstNodeId, held: &mut Held) {
        let ast = self.ast;
        match (ast.node(value).kind, ast.child_ids(value)) {
            (AstNodeKind::Identifier, _) => held.values.push(value),
            (AstNodeKind::Attribute, _) if dotted_expr_name(ast, value).is_some() => {
                held.values.push(value);
            }
            _ if is_none(ast, value) || wrapped_function(ast, value).is_some() => {
                held.values.push(value);
            }
            // In a class body a lambda is a value, like a function that has a name.
            (AstNodeKind::Lambda, _) if class_of_body(ast, value).is_some() => {
                held.values.push(value)
            }
            (AstNodeKind::BoolOp, parts) => {
                for &part in parts {
                    self.held(name, part, held);
                }
            }
            (AstNodeKind::Conditional, &[then, _, otherwise]) => {
                self.held(name, then, held);
                self.held(name, otherwise, held);
            }
            (AstNodeKind::Assign | AstNodeKind::NamedExpr, &[.., value]) => {
                self.held(name, value, held);
            }
            _ => {
                held.other = true;
                let mut given = Vec::new();
                self.given_back(value, &mut given);
                given.retain(|&given| ast.node_text(given) == name);
                held.values.append(&mut given);
            }
        }
    }

    /// Every binding in a statement or expression that belongs to the scope it is written in.
    fn bindings(&self, id: AstNodeId, out: &mut Vec<Binding<'a>>) {
        let ast = self.ast;
        let children = ast.child_ids(id);
        let node = ast.node(id);
        match node.kind {
            AstNodeKind::Import => {
                out.extend(
                    self.statements
                        .get(&id)
                        .into_iter()
                        .flat_map(|b| b.iter().cloned()),
                );
                return;
            }
            AstNodeKind::FunctionDef | AstNodeKind::ClassDef => {
                if let Some(&name) = children.first() {
                    out.push(Binding::Other(ast.node_text(name)));
                }
                return;
            }
            AstNodeKind::Lambda => return,
            AstNodeKind::Assign | AstNodeKind::NamedExpr => out.append(&mut self.assigned(id)),
            AstNodeKind::Loop if self.is_for(id) => out.append(&mut self.assigned(id)),
            AstNodeKind::AugAssign => self.targets(children.first().copied(), out),
            AstNodeKind::Container
                if node.detail == AstNodeDetail::Container(ContainerKind::AsPattern) =>
            {
                self.targets(children.last().copied(), out);
            }
            _ if self.is_case(id) => self.captures(children[0], out),
            _ if self.is_type_alias(id) => self.targets(children.first().copied(), out),
            _ => {}
        }
        for &child in children {
            self.bindings(child, out);
        }
    }

    /// The names that `del` takes away in a statement.
    fn deletions(&self, id: AstNodeId, out: &mut Vec<Binding<'a>>) {
        match self.ast.node(id).kind {
            AstNodeKind::Delete => self.targets(Some(id), out),
            AstNodeKind::FunctionDef | AstNodeKind::ClassDef | AstNodeKind::Lambda => {}
            _ => {
                for &child in self.ast.child_ids(id) {
                    self.deletions(child, out);
                }
            }
        }
    }

    fn is_for(&self, id: AstNodeId) -> bool {
        self.ast.node(id).detail == AstNodeDetail::Loop(octo_core::LoopKind::For)
    }

    /// A `case` clause: a pattern, perhaps a guard, and a block.
    fn is_case(&self, id: AstNodeId) -> bool {
        matches!(self.ast.node(id).kind, AstNodeKind::Opaque(_))
            && self.ast.node_text(id).starts_with("case")
            && self.ast.child_ids(id).len() > 1
    }

    /// `type name = ...`
    fn is_type_alias(&self, id: AstNodeId) -> bool {
        let is_target = |id: &AstNodeId| self.ast.node(*id).kind == AstNodeKind::Container;
        matches!(self.ast.node(id).kind, AstNodeKind::Opaque(_))
            && self.ast.node_text(id).starts_with("type ")
            && self.ast.child_ids(id).first().is_some_and(is_target)
    }

    /// The `[T]` of `def f[T](x)` and `class C[T]`.
    fn is_type_parameters(&self, id: AstNodeId) -> bool {
        matches!(self.ast.node(id).kind, AstNodeKind::Opaque(_))
            && self.ast.node_text(id).starts_with('[')
    }

    /// The names an assignment target binds. `a.b` and `a[0]` bind none.
    fn targets(&self, id: Option<AstNodeId>, out: &mut Vec<Binding<'a>>) {
        let Some(id) = id else { return };
        match self.ast.node(id).kind {
            AstNodeKind::Identifier => out.push(Binding::Other(self.ast.node_text(id))),
            AstNodeKind::Attribute | AstNodeKind::Subscript | AstNodeKind::Call => {}
            _ => {
                for &child in self.ast.child_ids(id) {
                    self.targets(Some(child), out);
                }
            }
        }
    }

    /// The names a `case` pattern binds: lone names, but not the class of `P(...)`.
    fn captures(&self, id: AstNodeId, out: &mut Vec<Binding<'a>>) {
        let ast = self.ast;
        match (ast.node(id).kind, ast.child_ids(id)) {
            (AstNodeKind::Import, [name]) => {
                let after = ast.node(id).span.end as usize;
                if !ast.text[after..].trim_start().starts_with('(') {
                    out.push(Binding::Other(ast.node_text(*name)));
                }
            }
            (AstNodeKind::Import, _) => {}
            (AstNodeKind::Identifier, _) => out.push(Binding::Other(ast.node_text(id))),
            (_, children) => {
                for &child in children {
                    self.captures(child, out);
                }
            }
        }
    }

    /// The bindings nested functions make here through `global` or `nonlocal`, each with the
    /// body it is in.
    fn outer_bindings(
        &self,
        id: AstNodeId,
        jump: JumpKind,
        out: &mut Vec<(AstNodeId, Binding<'a>)>,
    ) {
        let ast = self.ast;
        let children = ast.child_ids(id);
        let mut inner = Vec::new();
        for &child in children {
            self.outer_bindings(child, jump, &mut inner);
        }
        let kind = ast.node(id).kind;
        if matches!(kind, AstNodeKind::FunctionDef | AstNodeKind::ClassDef)
            && let Some((&body, signature)) = children.split_last()
        {
            let declared = self.declared(body, jump);
            let is_declared =
                |binding: &Binding| binding.name().is_some_and(|name| declared.contains(name));
            let is_owner = jump == JumpKind::Nonlocal && kind == AstNodeKind::FunctionDef;
            if !declared.is_empty() || (is_owner && !inner.is_empty()) {
                let mut own = Vec::new();
                self.bindings(body, &mut own);
                if is_owner {
                    // The nearest function that has the name is the one that is meant.
                    let mut names = own.clone();
                    signature
                        .iter()
                        .for_each(|&part| self.parameter_names(part, &mut names));
                    names.retain(|name| !is_declared(name));
                    inner.retain(|(_, binding)| {
                        names.iter().all(|name| name.name() != binding.name())
                    });
                }
                let own = own.into_iter().filter(is_declared);
                out.extend(own.map(|binding| (body, binding)));
            }
        }
        out.append(&mut inner);
    }

    /// The names of a parameter list; none for another part of a signature.
    fn parameter_names(&self, list: AstNodeId, out: &mut Vec<Binding<'a>>) {
        let ast = self.ast;
        if ast.node(list).kind != AstNodeKind::Parameters {
            return;
        }
        for &parameter in ast.child_ids(list) {
            let name = match ast.node(parameter).kind {
                AstNodeKind::Parameter => ast.child_ids(parameter).first().copied(),
                _ => Some(parameter),
            };
            self.targets(name, out);
        }
    }

    /// The names a function body declares `global` or `nonlocal`.
    fn declared(&self, body: AstNodeId, jump: JumpKind) -> FxHashSet<&'a str> {
        let ast = self.ast;
        let mut names = FxHashSet::default();
        let mut pending = vec![body];
        while let Some(id) = pending.pop() {
            let node = ast.node(id);
            if node.detail == AstNodeDetail::Jump(jump) {
                names.extend(ast.child_ids(id).iter().map(|&name| ast.node_text(name)));
            } else if !matches!(
                node.kind,
                AstNodeKind::FunctionDef | AstNodeKind::ClassDef | AstNodeKind::Lambda
            ) {
                pending.extend(ast.child_ids(id));
            }
        }
        names
    }

    fn enter(&mut self, kind: ScopeKind, body: &[AstNodeId], parameters: &[Binding<'a>]) {
        let mut scope = Scope {
            kind,
            now: State::default(),
            ever: State::default(),
            shared: FxHashMap::default(),
            controls: FxHashSet::default(),
            globals: FxHashSet::default(),
        };
        for parameter in parameters {
            let Some(&at) = parameter.name().and_then(|name| self.index.get(name)) else {
                continue;
            };
            let mut values = Values::named(OTHER);
            if let Binding::Default(_, value, outside) = parameter {
                let held = Held {
                    values: vec![*value],
                    other: true,
                };
                let default = self.hold(at, &held);
                self.tracked[at].defaults |= default.held;
                values = default.or(*outside);
            }
            scope.now.set(at, values);
        }
        scope.ever = scope.now.clone();
        let mut own = Vec::new();
        for &id in body {
            self.bindings(id, &mut own);
        }
        let mut elsewhere = FxHashSet::default();
        if self.declares_outer {
            if matches!(kind, ScopeKind::Function | ScopeKind::Class) {
                for &id in body {
                    elsewhere.extend(self.declared(id, JumpKind::Global));
                }
                let globals = elsewhere.iter().filter_map(|&name| self.index.get(name));
                scope.globals = globals.copied().collect();
                for &id in body {
                    elsewhere.extend(self.declared(id, JumpKind::Nonlocal));
                }
            }
            let jump = match kind {
                ScopeKind::Module => Some(JumpKind::Global),
                ScopeKind::Function => Some(JumpKind::Nonlocal),
                _ => None,
            };
            if let Some(jump) = jump {
                let mut outer = Vec::new();
                for &id in body {
                    self.outer_bindings(id, jump, &mut outer);
                }
                // The rest belongs further out.
                let own = own.iter().chain(parameters).filter_map(Binding::name);
                let own: FxHashSet<&str> = own.collect();
                outer.retain(|(_, binding)| {
                    let is_own = |name| own.contains(name) && !elsewhere.contains(name);
                    kind == ScopeKind::Module || binding.name().is_some_and(is_own)
                });
                for (function, binding) in outer {
                    let Some(change) = self.change(&binding) else {
                        continue;
                    };
                    scope.ever.change(change, Values::or);
                    if let Change::Name(at, values) = change {
                        let only = Some(function);
                        let shared = scope.shared.entry(at).or_insert(Shared { values, only });
                        shared.values = shared.values.or(values);
                        shared.only = shared.only.filter(|_| shared.only == only);
                    }
                }
            }
        }
        for binding in own {
            if binding.name().is_some_and(|name| elsewhere.contains(name)) {
                continue;
            }
            if let Some(change) = self.change(&binding) {
                scope.ever.change(change, Values::or);
                if kind == ScopeKind::Class
                    && let Change::Name(at, _) = change
                {
                    scope.now.set(at, Values::missing());
                }
            }
        }
        self.scopes.push(scope);
        for name in elsewhere {
            if let Some(&at) = self.index.get(name)
                && let Some((owner, values)) = self.find(at)
                && owner.shared.get(&at).and_then(|shared| shared.only) == body.first().copied()
            {
                self.scope().now.set(at, values);
                self.scope().controls.insert(at);
            }
        }
    }

    /// What `at` may be in the current statement.
    fn lookup(&self, at: usize) -> Values {
        self.find(at)
            .map_or(Values::default(), |(_, values)| values)
    }

    /// The scope that has the name, and what it may be in the current statement.
    fn find(&self, at: usize) -> Option<(&Scope, Values)> {
        // Whether the scopes further out are where they were when this code was reached.
        let mut current = true;
        let mut is_global = false;
        for (depth, scope) in self.scopes.iter().enumerate().rev() {
            if (scope.kind == ScopeKind::Class && depth + 1 != self.scopes.len())
                || (scope.kind != ScopeKind::Module && is_global)
            {
                continue;
            }
            is_global |= scope.globals.contains(&at);
            let (now, ever) = (scope.now.get(at).bound(), scope.ever.get(at));
            if current && scope.controls.contains(&at) {
                return Some((scope, now));
            }
            let values = match scope.shared.get(&at) {
                None if current || (scope.kind == ScopeKind::Module && now.is_bound()) => now,
                // Any call may have run one of the functions.
                Some(shared) if current => now.or(shared.values),
                _ => Values {
                    held: ever.held & (now.held | !self.tracked[at].defaults),
                    either: now.either,
                    maybe: now.maybe | (ever.stars & !now.stars),
                    ..ever
                },
            };
            if scope.kind == ScopeKind::Module
                || (ever.is_bound() && (scope.kind != ScopeKind::Class || values.is_bound()))
            {
                return Some((scope, values));
            }
            current &= scope.kind != ScopeKind::Function;
            // A class body does not see what the functions around it call by a name of its own.
            is_global |= ever.is_bound();
        }
        None
    }

    /// What the name of the module `at` also was when the function that is followed may have run.
    fn older(&self, at: usize) -> Option<Values> {
        let number = self.following?;
        let older = self.older.get(&at)?;
        self.find(at)
            .filter(|(scope, _)| scope.kind == ScopeKind::Module)?;
        // The function must have been there at the call.
        let first = older.partition_point(|older| older.functions <= number);
        let was = older.get(first)?.was.bound();
        was.is_bound().then_some(was)
    }

    /// Whether the name that `binding` binds may be that import already, perhaps in another
    /// spelling: `from a import b` and `import a.b as b`.
    fn may_be_already(&self, binding: &Binding<'a>) -> bool {
        let Binding::Import(name, import) = binding else {
            return false;
        };
        let Some(&at) = self.index.get(&**name) else {
            return false;
        };
        let now = self.scopes[self.scopes.len() - 1].now.get(at);
        let text = |import| name_alone(import).map(|name| name.text);
        let known = self.meaning(at, now).imports;
        known.iter().any(|known| text(known) == text(import))
    }

    /// Binds names in order.
    fn bind_all(&mut self, bindings: &[Binding<'a>]) {
        for binding in bindings {
            if let Some(change) = self.change(binding) {
                self.replace(change);
            }
        }
    }

    /// Makes `change` in the scope, and keeps what a function may have seen before it.
    fn replace(&mut self, change: Change) {
        self.keep_older(match change {
            Change::Name(at, _) => at..at + 1,
            // An `import *` may replace any name.
            Change::Star(_) => 0..self.tracked.len(),
        });
        self.scope().now.change(change, |_, after| after);
    }

    /// Called before the module no longer has what these names are now.
    fn keep_older(&mut self, names: Range<usize>) {
        if self.scopes.len() > 1 {
            return;
        }
        for at in names {
            self.keep(at, self.scopes[0].now.get(at));
        }
    }

    /// Keeps `was` as what the name `at` of the module was, if a function may have seen it.
    fn keep(&mut self, at: usize, was: Values) {
        let functions = self.functions_at_call;
        if self.scopes.len() > 1 || functions == 0 {
            return;
        }
        let older = self.older.entry(at).or_default();
        match older.last_mut() {
            Some(last) if last.functions == functions => last.was = last.was.join(was),
            _ => older.push(Older { functions, was }),
        }
    }

    /// Binds names in `state`, though it may not come to that.
    fn may_bind(&mut self, state: &mut State, bindings: &[Binding<'a>]) {
        for binding in bindings {
            if let Some(change) = self.change(binding) {
                state.change(change, Values::join);
            }
        }
    }

    fn may_bind_now(&mut self, bindings: &[Binding<'a>]) {
        let mut now = std::mem::take(&mut self.scope().now);
        self.may_bind(&mut now, bindings);
        self.scope().now = now;
    }

    /// The scope statements bind names in.
    fn scope(&mut self) -> &mut Scope {
        self.scopes.last_mut().expect("inside a scope")
    }

    fn join(&mut self, other: &State) {
        self.scope().now.join(other);
    }

    fn walk_all(&mut self, ids: &[AstNodeId]) {
        for &id in ids {
            self.walk(id);
        }
    }

    /// Follows one statement or expression in the order it runs.
    fn walk(&mut self, id: AstNodeId) {
        if !self.tick() {
            return;
        }
        let ast = self.ast;
        let node = ast.node(id);
        let children = ast.child_ids(id);
        match node.kind {
            AstNodeKind::Identifier => self.use_name(id),
            // A function of the module may run here.
            AstNodeKind::Call => {
                self.walk_all(children);
                self.functions_at_call = self.later.len();
            }
            // A decorator is called without a `Call`, after the function or class is made and
            // before its name is bound.
            AstNodeKind::Decorated => {
                let name = children
                    .last()
                    .and_then(|&made| ast.child_ids(made).first());
                let at = name.and_then(|&name| self.index.get(ast.node_text(name)).copied());
                let before = at.map(|at| (at, self.scope().now.get(at)));
                self.walk_all(children);
                self.functions_at_call = self.later.len();
                if let Some((at, was)) = before {
                    self.keep(at, was);
                }
            }
            // Only what an attribute is read from is a name here.
            AstNodeKind::Attribute => self.walk_all(children.get(..1).unwrap_or_default()),
            AstNodeKind::KeywordArg => {
                self.walk_all(children.get(1..).unwrap_or_default());
            }
            AstNodeKind::Import => {
                if let Some(bindings) = self.statements.get(&id).cloned() {
                    for (binding, name) in bindings.iter().zip(imported_names(ast, id)) {
                        if self.may_be_already(binding) {
                            self.names.insert_repeated(name);
                        }
                    }
                    self.bind_all(&bindings);
                }
            }
            AstNodeKind::ControlJump | AstNodeKind::Return | AstNodeKind::Raise => {
                let ends = !matches!(
                    node.detail,
                    AstNodeDetail::Jump(JumpKind::Pass | JumpKind::Global | JumpKind::Nonlocal)
                );
                if node.kind != AstNodeKind::ControlJump {
                    self.walk_all(children);
                }
                if node.kind == AstNodeKind::Raise {
                    // What a function that was called on this way saw is lost with it.
                    self.keep_older(0..self.tracked.len());
                }
                if ends {
                    // Nothing after this in the block runs, so it adds nothing where paths meet.
                    self.scope().now = State::default();
                }
            }
            AstNodeKind::Assign | AstNodeKind::NamedExpr => {
                let [target, values @ ..] = children else {
                    return;
                };
                self.walk_all(values);
                if !values
                    .last()
                    .is_some_and(|&value| is_annotation(ast, value))
                {
                    let kept = self.kept(*target, values);
                    self.walk_target(*target);
                    self.bind_all(&self.assigned(id));
                    for (at, value) in kept {
                        self.scope()
                            .now
                            .change(Change::Name(at, value), Values::join);
                    }
                }
            }
            AstNodeKind::AugAssign => {
                self.walk_all(children);
                if let Some(&target) = children.first() {
                    self.assign(target);
                }
            }
            AstNodeKind::Container
                if node.detail == AstNodeDetail::Container(ContainerKind::AsPattern) =>
            {
                if let [value, target] = *children {
                    self.walk(value);
                    self.assign(target);
                }
            }
            AstNodeKind::Delete => {
                self.walk_all(children);
                let mut names = Vec::new();
                for &child in children {
                    self.targets(Some(child), &mut names);
                }
                // Without a name of its own, a class has that of a base class again.
                let gone = match self.scope().kind {
                    ScopeKind::Class => Values::missing(),
                    _ => Values::default(),
                };
                for name in names {
                    if let Some(Change::Name(at, _)) = self.change(&name) {
                        self.replace(Change::Name(at, gone));
                    }
                }
            }
            AstNodeKind::FunctionDef => self.walk_function(children),
            AstNodeKind::Lambda => self.walk_lambda(children),
            AstNodeKind::ClassDef => {
                let [name, bases @ .., body] = children else {
                    return;
                };
                let mut parameters = Vec::new();
                for &part in bases {
                    match self.is_type_parameters(part) {
                        true => self.targets(Some(part), &mut parameters),
                        false => self.walk(part),
                    }
                }
                let body = std::slice::from_ref(body);
                let numbered = self.numbered.len();
                self.enter(ScopeKind::Class, body, &parameters);
                self.walk_all(body);
                let scope = self.scopes.pop();
                let names = scope.iter().flat_map(|scope| {
                    let names = scope.now.named.iter();
                    // What the body declares `global` is not a name of the class.
                    names.filter(|(at, _)| !scope.globals.contains(at))
                });
                let bound = names.filter(|(_, values)| values.bound().is_bound());
                let of_class = bound.map(|(&at, &values)| {
                    let mut held = self.held_by(at, values).unwrap_or_default();
                    held.other |= held.values.is_empty();
                    let may_be_missing = values.named & MISSING != 0;
                    let of_class = OfClass {
                        held,
                        may_be_missing,
                    };
                    (self.tracked[at].name.clone(), of_class)
                });
                let of_class = of_class.collect();
                self.meanings.of_classes.insert(id, of_class);
                // Nothing outside sees the names of the class.
                self.free_numbers(numbered);
                self.assign(*name);
            }
            AstNodeKind::Comprehension if node.detail == AstNodeDetail::None => {
                self.walk_comprehension(id, children);
            }
            AstNodeKind::If => self.walk_if(children),
            AstNodeKind::BoolOp if children.len() == 2 && assigns(ast, id) => {
                let otherwise = self.walk_condition(id);
                self.join(&otherwise);
            }
            // `assert False` never goes on.
            _ if self.never_holds(id) => {
                self.walk_all(children);
                self.scope().now = State::default();
            }
            AstNodeKind::Assert if assigns(ast, id) => {
                let [condition, message @ ..] = children else {
                    return;
                };
                let fails = self.walk_condition(*condition);
                let holds = std::mem::replace(&mut self.scope().now, fails);
                self.walk_all(message);
                self.scope().now = holds;
            }
            AstNodeKind::Conditional if let &[then, condition, other] = children => {
                let otherwise = self.walk_condition(condition);
                self.walk(then);
                let after = std::mem::replace(&mut self.scope().now, otherwise);
                self.walk(other);
                self.join(&after);
            }
            AstNodeKind::Loop => self.walk_loop(id, children),
            AstNodeKind::With => self.walk_with(children),
            AstNodeKind::Try => self.walk_try(children),
            _ if self.is_type_alias(id) => {
                self.walk_all(&children[1..]);
                self.assign(children[0]);
            }
            _ if self.is_case(id) => {
                let before = self.scope().now.clone();
                let mut captured = Vec::new();
                self.captures(children[0], &mut captured);
                self.bind_all(&captured);
                self.walk_all(&children[1..]);
                self.join(&before);
            }
            _ => self.walk_all(children),
        }
    }

    /// What the names in `target` are now, for those that `values` may give back: after
    /// `f = wrap(f)` or `f = f or g`, `f` may still be what it was.
    fn kept(&self, target: AstNodeId, values: &[AstNodeId]) -> Vec<(usize, Values)> {
        let mut names = Vec::new();
        self.targets(Some(target), &mut names);
        let mut given = Vec::new();
        for &value in values {
            self.given_back(value, &mut given);
        }
        let given: FxHashSet<&str> = given.iter().map(|&id| self.ast.node_text(id)).collect();
        let names = names.iter().filter_map(Binding::name);
        let kept = names.filter(|name| given.contains(name));
        let kept = kept.filter_map(|name| self.index.get(name).copied());
        kept.map(|at| (at, self.without_values(at))).collect()
    }

    /// What `at` may be in the current statement by imports. A value that is a name is recorded as
    /// a value itself.
    fn without_values(&self, at: usize) -> Values {
        Values {
            held: 0,
            ..self.lookup(at)
        }
    }

    /// The names that `value` may be. A call may give back what it gets.
    fn given_back(&self, value: AstNodeId, out: &mut Vec<AstNodeId>) {
        let children = self.ast.child_ids(value);
        let parts = match self.ast.node(value).kind {
            AstNodeKind::Identifier => {
                out.push(value);
                return;
            }
            AstNodeKind::Attribute
            | AstNodeKind::Subscript
            | AstNodeKind::Lambda
            | AstNodeKind::Comprehension => return,
            AstNodeKind::Call | AstNodeKind::KeywordArg => children.get(1..).unwrap_or_default(),
            _ => children,
        };
        for &part in parts {
            self.given_back(part, out);
        }
    }

    /// Walks what a target reads, then binds the names it writes.
    fn assign(&mut self, target: AstNodeId) {
        self.walk_target(target);
        let mut names = Vec::new();
        self.targets(Some(target), &mut names);
        self.bind_all(&names);
    }

    /// Uses the names in an assignment target that it does not bind.
    fn walk_target(&mut self, target: AstNodeId) {
        let mut pending = vec![target];
        while let Some(id) = pending.pop() {
            match self.ast.node(id).kind {
                AstNodeKind::Identifier => {}
                AstNodeKind::Attribute | AstNodeKind::Subscript | AstNodeKind::Call => {
                    self.walk(id);
                }
                _ => pending.extend(self.ast.child_ids(id)),
            }
        }
    }

    /// The names of a parameter list; their defaults and types are read outside the function.
    fn parameters(&mut self, list: AstNodeId) -> Vec<Binding<'a>> {
        let ast = self.ast;
        let mut names = Vec::new();
        for &parameter in ast.child_ids(list) {
            if ast.node(parameter).kind != AstNodeKind::Parameter {
                self.targets(Some(parameter), &mut names);
            } else if let Some((&name, rest)) = ast.child_ids(parameter).split_first() {
                // `*args: T` nests the starred name.
                self.targets(Some(name), &mut names);
                self.walk_all(rest);
            }
        }
        for (name, value, value_text) in named_defaults(ast, list) {
            let text = ast.node_text(name);
            let outside = self.index.get(text).filter(|_| value_text == text);
            let outside = outside.map(|&at| self.without_values(at));
            names.push(Binding::Default(text, value, outside.unwrap_or_default()));
        }
        names
    }

    fn walk_function(&mut self, children: &[AstNodeId]) {
        let [name, signature @ .., body] = children else {
            return;
        };
        let mut parameters = Vec::new();
        for &part in signature {
            if self.ast.node(part).kind == AstNodeKind::Parameters {
                parameters.extend(self.parameters(part));
            } else if self.is_type_parameters(part) {
                self.targets(Some(part), &mut parameters);
            } else {
                self.walk(part);
            }
        }
        self.assign(*name);
        self.function_body(std::slice::from_ref(body), parameters);
    }

    /// Follows a function body now, or later if it is not inside another function.
    fn function_body(&mut self, body: &[AstNodeId], parameters: Vec<Binding<'a>>) {
        let around = self.scopes[1..].iter();
        if around
            .clone()
            .any(|scope| scope.kind == ScopeKind::Function)
        {
            self.walk_body(body, &parameters);
        } else {
            self.later.push(Later {
                body: body.to_vec(),
                parameters,
                // Functions do not see the names of a class around them.
                around: around
                    .filter(|scope| scope.kind != ScopeKind::Class)
                    .cloned()
                    .collect(),
            });
        }
    }

    fn walk_body(&mut self, body: &[AstNodeId], parameters: &[Binding<'a>]) {
        self.enter(ScopeKind::Function, body, parameters);
        self.walk_all(body);
        self.scopes.pop();
    }

    fn walk_lambda(&mut self, children: &[AstNodeId]) {
        let (parameters, body) = match children {
            [list, body @ ..] if self.ast.node(*list).kind == AstNodeKind::Lambda => {
                (self.parameters(*list), body)
            }
            _ => (Vec::new(), children),
        };
        self.function_body(body, parameters);
    }

    fn walk_comprehension(&mut self, id: AstNodeId, children: &[AstNodeId]) {
        let ast = self.ast;
        let (clauses, rest): (Vec<AstNodeId>, Vec<AstNodeId>) = children
            .iter()
            .partition(|&&c| ast.node(c).detail == AstNodeDetail::Clause(ClauseKind::ForIn));
        // The first iterable belongs to the scope outside.
        if let Some(&first) = clauses.first()
            && let Some(&iterable) = ast.child_ids(first).last()
        {
            self.walk(iterable);
        }
        self.enter(ScopeKind::Comprehension, &[], &[]);
        for (at, &clause) in clauses.iter().enumerate() {
            let [targets @ .., iterable] = ast.child_ids(clause) else {
                continue;
            };
            if at > 0 {
                self.walk(*iterable);
            }
            let mut names = Vec::new();
            for &target in targets {
                self.targets(Some(target), &mut names);
            }
            self.bind_all(&names);
            let scope = self.scope();
            scope.ever.clone_from(&scope.now);
        }
        for part in rest {
            self.walk(part);
        }
        self.scopes.pop();
        // `:=` inside binds outside.
        let mut names = Vec::new();
        self.bindings(id, &mut names);
        self.may_bind_now(&names);
    }

    /// Leaves what the names are if `id` is true, and returns what they are if it is not. An operand
    /// of `and` or `or` may not run.
    fn walk_condition(&mut self, id: AstNodeId) -> State {
        let ast = self.ast;
        let operator = ast.op_text(id).trim();
        match (ast.node(id).kind, ast.child_ids(id)) {
            (AstNodeKind::BoolOp, &[a, b]) if assigns(ast, id) => {
                let mut otherwise = self.walk_condition(a);
                if operator == "and" {
                    otherwise.join(&self.walk_condition(b));
                    otherwise
                } else {
                    let then = std::mem::replace(&mut self.scope().now, otherwise);
                    let otherwise = self.walk_condition(b);
                    self.join(&then);
                    otherwise
                }
            }
            (AstNodeKind::UnaryOp, &[operand]) if operator == "not" => {
                let otherwise = self.walk_condition(operand);
                std::mem::replace(&mut self.scope().now, otherwise)
            }
            _ => {
                self.walk(id);
                match self.ast.node_text(id) {
                    // As it is never false, no way goes past it. Only what a class surely has
                    // needs that: elsewhere it could cut what the object of a `with` lets through.
                    "True" | "1" if self.scope().kind == ScopeKind::Class => State::default(),
                    _ => self.scope().now.clone(),
                }
            }
        }
    }

    fn walk_if(&mut self, children: &[AstNodeId]) {
        let detail = |id: AstNodeId| self.ast.node(id).detail;
        let is_else = |&id: &AstNodeId| detail(id) == AstNodeDetail::Clause(ClauseKind::Else);
        let exhaustive = children.last().is_some_and(is_else);
        let [condition, then, clauses @ ..] = children else {
            return self.walk_all(children);
        };
        let mut before = self.walk_condition(*condition);
        let mut after = State::default();
        self.walk(*then);
        after.join(&self.scope().now);
        for &clause in clauses {
            self.scope().now.clone_from(&before);
            let parts = self.ast.child_ids(clause);
            if let [condition, _] = parts {
                before = self.walk_condition(*condition);
            }
            if let Some(&block) = parts.last() {
                self.walk(block);
            }
            after.join(&self.scope().now);
        }
        if !exhaustive {
            after.join(&before);
        }
        self.scope().now = after;
    }

    /// A body that may run any number of times: its start may follow its end.
    fn walk_loop(&mut self, id: AstNodeId, children: &[AstNodeId]) {
        let (target, rest) = match children {
            [target, iterable, rest @ ..] if self.is_for(id) => {
                self.walk(*iterable);
                (Some(*target), rest)
            }
            _ => (None, children),
        };
        if let (Some(target), [_, iterable, ..]) = (target, children)
            && is_filled_literal(self.ast, *iterable)
        {
            self.walk_target(target);
            self.bind_all(&self.assigned(id));
        }
        // `break` and `continue` leave with whatever the body has bound so far.
        let mut names = Vec::new();
        self.bindings(id, &mut names);
        self.may_bind_now(&names);
        let left = self.scope().now.clone();
        if let Some(target) = target {
            self.walk_target(target);
            self.bind_all(&self.assigned(id));
        }
        for &part in rest {
            if self.ast.node(part).kind == AstNodeKind::Else {
                // It may also run without the body.
                self.join(&left);
            }
            if target.is_none() && Some(&part) == children.first() {
                // The body runs if the condition of a `while` is true.
                self.walk_condition(part);
            } else {
                self.walk(part);
            }
        }
        self.join(&left);
    }

    /// Whether `id` is `assert False`.
    fn never_holds(&self, id: AstNodeId) -> bool {
        let condition = self.ast.child_ids(id).first();
        self.ast.node(id).kind == AstNodeKind::Assert
            && condition.is_some_and(|&id| matches!(self.ast.node_text(id), "False" | "0"))
    }

    /// Whether a `raise`, an `assert False` or an import runs in `id`.
    fn may_fail(&self, id: AstNodeId, is_left_early: bool) -> bool {
        match self.ast.node(id).kind {
            AstNodeKind::Raise => true,
            _ if self.never_holds(id) => true,
            // Before a `return`, it would only bring back what the names were.
            AstNodeKind::Import => !is_left_early,
            AstNodeKind::FunctionDef | AstNodeKind::Lambda => false,
            _ => {
                let mut parts = self.ast.child_ids(id).iter();
                parts.any(|&part| self.may_fail(part, is_left_early))
            }
        }
    }

    fn has_call(&self, id: AstNodeId) -> bool {
        let mut parts = subtree(self.ast, id).into_iter();
        parts.any(|id| self.ast.node(id).kind == AstNodeKind::Call)
    }

    /// The object of a `with` may catch what the body raises, which may be after any part of it. For
    /// imports, only a `raise`, an `assert False` and an import count: to say of every body that it
    /// may not have run hides more. For the values of a variable, a call counts as well.
    fn walk_with(&mut self, children: &[AstNodeId]) {
        let Some((&body, items)) = children.split_last() else {
            return;
        };
        self.walk_all(items);
        let mut raised = self.scope().now.clone();
        self.walk(body);
        let is_left_early = self.scope().now.is_empty();
        let mut names = Vec::new();
        self.bindings(body, &mut names);
        self.may_bind(&mut raised, &names);
        if self.may_fail(body, is_left_early) {
            self.join(&raised);
        } else if !names.is_empty() && !is_left_early && self.has_call(body) {
            self.scope().now.merge(&raised, Values::or_values);
        }
    }

    /// A handler may start after any part of the body.
    fn walk_try(&mut self, children: &[AstNodeId]) {
        let ast = self.ast;
        let Some((&body, clauses)) = children.split_first() else {
            return;
        };
        let mut failed = self.scope().now.clone();
        self.walk(body);
        let mut done = self.scope().now.clone();
        let finished = done.clone();
        // An import that fails binds nothing, and after the last one nothing is left to fail.
        let imports_one = |id| self.statements.get(id).is_some_and(|b| b.len() == 1);
        let before_failing = match ast.child_ids(body) {
            [before @ .., last] if imports_one(last) => before,
            all => all,
        };
        let mut names = Vec::new();
        for &statement in before_failing {
            self.bindings(statement, &mut names);
        }
        self.may_bind(&mut failed, &names);
        let mut handled = State::default();
        let mut last = None;
        for &clause in clauses {
            match ast.node(clause).kind {
                AstNodeKind::Except => {
                    self.scope().now.clone_from(&failed);
                    self.walk_all(ast.child_ids(clause));
                    handled.join(&self.scope().now);
                }
                AstNodeKind::Finally => last = Some(clause),
                _ => {
                    self.scope().now.clone_from(&done);
                    self.walk_all(ast.child_ids(clause));
                    done.clone_from(&self.scope().now);
                }
            }
        }
        self.scope().now = done;
        self.join(&handled);
        if let Some(last) = last {
            // It also runs when the body or a clause fails, but then nothing after it does.
            let mut after = self.scope().now.clone();
            let mut names = Vec::new();
            for &clause in clauses.iter().filter(|&&clause| clause != last) {
                self.bindings(clause, &mut names);
            }
            failed.join(&finished);
            self.may_bind(&mut failed, &names);
            self.join(&failed);
            self.walk_all(ast.child_ids(last));
            let mut names = Vec::new();
            self.bindings(last, &mut names);
            self.may_bind(&mut after, &names);
            self.scope().now.keep(&after);
        }
    }

    fn use_name(&mut self, id: AstNodeId) {
        let ast = self.ast;
        let Some(&at) = self.index.get(ast.node_text(id)) else {
            return;
        };
        let values = self.lookup(at);
        if let Some(held) = self.held_by(at, values) {
            self.meanings.values.insert(id, held);
        }
        let meaning = self.meaning(at, values);
        let was = self.older(at).filter(|&was| was != values);
        if let Some(was) = was {
            self.use_older(id, at, was, &meaning);
        }
        if meaning.imports.is_empty() {
            return;
        }
        let known = self.uses.get_key_value(&meaning);
        let meaning = &known.map_or_else(|| Arc::new(meaning), |(known, _)| Arc::clone(known));
        self.meanings.imports.insert(id, Arc::clone(meaning));
        self.publish(id, meaning, None);
        self.publish_modules(id, at, was.map_or(values, |was| values.or(was)));
    }

    /// Notes where the name at `id` and what is read from it can only be a module, whatever of
    /// `values` the name has.
    fn publish_modules(&mut self, id: AstNodeId, at: usize, values: Values) {
        let meaning = self.meaning(at, values);
        if !meaning.is_only_module() {
            return;
        }
        self.names.insert_module(id);
        let mut attributes = String::new();
        let mut node = id;
        while let Some((outer, attribute)) = read_from(self.ast, node) {
            if !attributes.is_empty() {
                attributes.push('.');
            }
            attributes.push_str(attribute);
            if !meaning.has_loaded(&attributes) {
                break;
            }
            self.names.insert_module(outer);
            node = outer;
        }
    }

    /// Publishes what `meaning` names at the name `id` and at what is read from it: in
    /// `name.a.b`, a module of the project may pass on what it imported. With `beside`, `meaning`
    /// is what the name also was, and only what `beside` does not give at a place is added there.
    fn publish(&mut self, id: AstNodeId, meaning: &Arc<Meaning>, beside: Option<&Meaning>) {
        let (ast, targets) = (self.ast, self.targets);
        let mut attributes = String::new();
        let mut node = id;
        loop {
            let names_of = |of: &Meaning| match attributes.as_str() {
                "" => of.names(targets, name_alone),
                attributes => targets.get(of, attributes).unwrap_or_default().to_vec(),
            };
            let known = beside.map(names_of).unwrap_or_default();
            for mut name in names_of(meaning) {
                if known.iter().any(|known| known.text == name.text) {
                    continue;
                }
                // It may be what the name is at the end instead, so it makes nothing sure.
                name.or_own |= beside.is_some();
                let name = self.names.intern(&name);
                self.names.insert(node, name);
            }
            let Some((outer, attribute)) = read_from(ast, node) else {
                break;
            };
            if !attributes.is_empty() {
                attributes.push('.');
            }
            attributes.push_str(attribute);
            node = outer;
        }
        if !self.uses.contains_key(meaning) {
            self.uses.insert(Arc::clone(meaning), BTreeSet::new());
        }
        if let Some(known) = self.uses.get_mut(meaning)
            && !known.contains(&*attributes)
        {
            known.insert(attributes.into());
        }
    }

    /// Records what the name at `id` also was, beside what it `is`.
    fn use_older(&mut self, id: AstNodeId, at: usize, was: Values, is: &Meaning) {
        let meaning = self.meaning(at, was);
        let meaning = (!meaning.imports.is_empty()).then(|| Arc::new(meaning));
        if let Some(meaning) = &meaning {
            self.publish(id, meaning, Some(is));
        }
        let held = self.held_by(at, was).unwrap_or_else(|| Held {
            values: Vec::new(),
            other: was.named & OTHER != 0,
        });
        self.meanings.older.insert(id, OlderName { meaning, held });
    }

    /// Which values the name `at` may hold; `None` if it holds none that is written as a name.
    fn held_by(&self, at: usize, values: Values) -> Option<Held> {
        if values.held == 0 {
            return None;
        }
        let known = self.tracked[at].values.iter().enumerate();
        let held = known.filter(|(number, _)| values.held & (1 << number) != 0);
        Some(Held {
            values: held.map(|(_, &value)| value).collect(),
            other: values.named & OTHER != 0,
        })
    }

    fn held_as(&self, at: usize, values: Values) -> Option<(Box<str>, Held)> {
        Some((self.tracked[at].name.clone(), self.held_by(at, values)?))
    }

    fn meaning(&self, at: usize, values: Values) -> Meaning {
        let tracked = &self.tracked[at];
        let named = tracked.imports.iter().enumerate();
        let named = named.filter(|(number, _)| values.named & (2 << number) != 0);
        let mut imports: Vec<Import> = named.map(|(_, import)| import.clone()).collect();
        imports.extend(self.star_imports(values, &tracked.name));
        let loaded = tracked.modules.iter();
        let loaded = loaded.filter(|&&module| self.lookup(module).named & OTHER != 0);
        Meaning {
            imports,
            own: values.is_own(),
            replaced: values.named & LAST == 0,
            loaded: loaded.map(|&at| self.tracked[at].name.clone()).collect(),
        }
    }

    /// Each `import *` that may bring `name`, once.
    fn star_imports(&self, values: Values, name: &str) -> Vec<Import> {
        let mut imports = Vec::new();
        for (number, (_, module)) in self.stars.iter().enumerate() {
            let has = |stars: u64| stars & (1 << number) != 0;
            if has(values.stars) {
                let star = if has(values.maybe) {
                    Star::Maybe
                } else if has(values.either) {
                    Star::Either
                } else {
                    Star::Always
                };
                let import = Import {
                    star,
                    ..Import::name(Arc::clone(module), name)
                };
                imports.retain(|known| *known != import);
                imports.push(import);
            }
        }
        imports
    }

    /// The imports the module's top level ends with.
    fn export(&self, exports: &mut PythonExports) {
        exports.stars = self.star_imports(self.scopes[0].now.others, "");
        for (at, tracked) in self.tracked.iter().enumerate() {
            let values = self.lookup(at);
            // The file may bind a name and delete it again.
            if !values.is_own() {
                exports.defined.remove(&tracked.name);
            }
            if !values.is_bound() && !exports.stars.is_empty() {
                exports.deleted.insert(tracked.name.clone());
            }
            let meaning = self.meaning(at, values);
            // What only a `*` may bring is asked for when it is needed.
            if meaning.imports.iter().any(|import| !import.is_star())
                || (meaning.own && !meaning.imports.is_empty())
            {
                exports.imported.insert(tracked.name.clone(), meaning);
            }
        }
    }

    /// The other names of the module's top level, `__all__` and `import *`.
    fn define(&self, body: &[AstNodeId], exports: &mut PythonExports) {
        let ast = self.ast;
        // Each binding, and whether it surely runs.
        let mut bindings: Vec<(Binding, bool)> = Vec::new();
        let mut outer = Vec::new();
        // How many bindings came before the last `del` of a name, and before the last one that may
        // not run.
        let mut gone: FxHashMap<String, usize> = FxHashMap::default();
        let mut perhaps_gone = FxHashMap::default();
        for &id in body {
            let is_branch = matches!(
                ast.node(id).kind,
                AstNodeKind::If | AstNodeKind::Loop | AstNodeKind::Try | AstNodeKind::Opaque(_)
            );
            let mut new = Vec::new();
            self.bindings(id, &mut new);
            exports.star_in_branch |=
                is_branch && new.iter().any(|new| matches!(new, Binding::Star(..)));
            bindings.extend(new.into_iter().map(|new| (new, !is_branch)));
            let mut deleted = Vec::new();
            self.deletions(id, &mut deleted);
            let deleted = deleted.iter().filter_map(Binding::name);
            let deleted = deleted.map(|name| (name.to_string(), bindings.len()));
            if is_branch {
                perhaps_gone.extend(deleted);
            } else {
                gone.extend(deleted);
            }
            if self.declares_outer {
                self.outer_bindings(id, JumpKind::Global, &mut outer);
            }
        }
        bindings.extend(outer.into_iter().map(|(_, binding)| (binding, false)));
        let mut always = BTreeSet::new();
        let mut lists = 0;
        for (at, (binding, surely_runs)) in bindings.into_iter().enumerate() {
            let is_before = |gone: &FxHashMap<String, usize>| {
                let gone = binding.name().and_then(|name| gone.get(name));
                gone.is_some_and(|&before| at < before)
            };
            if is_before(&gone) {
                continue;
            }
            if let Some(name) = binding.name() {
                let names = if surely_runs && !is_before(&perhaps_gone) {
                    &mut always
                } else {
                    &mut exports.in_branch
                };
                names.insert(name.into());
            }
            match binding {
                Binding::Other("__all__") | Binding::Value("__all__", _) => lists += 1,
                Binding::Other(name) | Binding::Value(name, _) | Binding::Default(name, ..) => {
                    exports.defined.insert(name.into());
                }
                Binding::Import(..) | Binding::Star(..) | Binding::Module(_) => {}
            }
        }
        let perhaps_gone = perhaps_gone.into_keys().map(Box::from);
        exports.in_branch.extend(perhaps_gone);
        exports.in_branch.retain(|name| !always.contains(name));
        if lists > 0 {
            let listed = body.iter().find_map(|&id| match *ast.child_ids(id) {
                [target, .., value]
                    if ast.node(id).kind == AstNodeKind::Assign
                        && ast.node_text(target) == "__all__" =>
                {
                    string_list(ast, value)
                }
                _ => None,
            });
            let is_only = lists == 1 && !gone.contains_key("__all__");
            exports.all = match listed {
                Some(names) if is_only && !ast.text.contains("__all__.") => {
                    DunderAll::Listed(names)
                }
                _ => DunderAll::Unknown,
            };
        }
    }
}

/// The strings of a list or tuple that holds nothing else.
pub(crate) fn string_list(ast: &NormalizedAst, id: AstNodeId) -> Option<Vec<Box<str>>> {
    if !matches!(
        ast.node(id).detail,
        AstNodeDetail::Container(ContainerKind::List | ContainerKind::Tuple)
    ) {
        return None;
    }
    ast.child_ids(id)
        .iter()
        .map(|&item| {
            if ast.node(item).detail != AstNodeDetail::Literal(LiteralKind::String) {
                return None;
            }
            let parts = string_literal_parts(ast.language, ast.node_text(item))?;
            Some(parts.iter().map(|part| part.body.as_ref()).collect())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use octo_core::{AstNodeId, FileId, LanguageId};

    /// What each use of `f` in `source` may be, in order.
    fn meanings_of_f(source: &str) -> Vec<String> {
        let file = crate::parse_and_lower_file(FileId(0), LanguageId::Python, source.into());
        let ids = (0..file.ast.nodes.len()).map(|at| AstNodeId(at as u32));
        let uses = ids.filter(|&id| file.ast.node_text(id) == "f");
        let meanings = uses.filter_map(|id| file.meanings.imports.get(&id));
        let text = |meaning: &std::sync::Arc<super::Meaning>| {
            let imports = meaning.imports.iter().map(|import| {
                let star = if import.is_star() { "*" } else { "" };
                format!("{}:{}{star}", import.module, import.path)
            });
            let own = meaning.own.then(|| "own".to_string());
            imports.chain(own).collect::<Vec<_>>().join(" ")
        };
        meanings.map(text).collect()
    }

    #[test]
    fn a_name_keeps_the_imports_that_are_valid_at_its_place() {
        for (source, expected) in [
            (
                "import a.b as f\nuse(f)\nfrom a import b as f\nuse(f)\n",
                vec!["a.b:", "a:b"],
            ),
            ("from a import *\nuse(f)\n", vec!["a:f*"]),
            (
                "if c:\n    from . import f\nelse:\n    def f(): pass\nuse(f)\n",
                vec![".:f own"],
            ),
            (
                "from a import f\nif c:\n    from b import *\nuse(f)\n",
                vec!["a:f b:f*"],
            ),
        ] {
            assert_eq!(meanings_of_f(source), expected, "{source}");
        }
    }
}
