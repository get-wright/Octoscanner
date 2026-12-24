//! What a Python name means where it is used, according to the imports that reach it.
//!
//! Python decides per scope: a name bound anywhere in a function is local to it. Within a scope
//! the statements are followed in order, so `f = None` after `from a import f` ends the import,
//! while an import in one branch leaves a name that may be either. A function body runs later:
//! it sees the module as it is in the end, and every value the functions around it ever give a
//! name.

use crate::ParseLimits;
use crate::names::{Import, ImportTargets, Meaning, UsedImports, name_hash};
use crate::python_index::{PyImport, import_statement};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ClauseKind, ContainerKind, FullName, ImportedNames,
    ImportedNamesBuilder, InternedName, JumpKind, LiteralKind, NormalizedAst, string_literal_parts,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::rc::Rc;
use std::sync::Arc;

/// What a module makes available and uses of others, without positions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PythonImports {
    pub(crate) uses: UsedImports,
    pub(crate) exports: PythonExports,
}

/// The names a module has at its top level.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PythonExports {
    /// Names bound by an import, with everything they may be. Sorted by name.
    pub(crate) imported: Vec<(Box<str>, Meaning)>,
    /// The modules of `from m import *`, in order.
    pub(crate) stars: Vec<Arc<str>>,
    /// Hashes of the names bound in another way. Sorted.
    pub(crate) defined: Vec<u64>,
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

impl PythonExports {
    pub(crate) fn imports(&self, name: &str) -> Option<&Meaning> {
        let at = self
            .imported
            .binary_search_by(|(known, _)| (**known).cmp(name))
            .ok()?;
        Some(&self.imported[at].1)
    }

    pub(crate) fn defines(&self, name: &str) -> bool {
        self.defined.binary_search(&name_hash(name)).is_ok()
    }
}

/// What a name may be: [`OTHER`], and a bit for each of its imports. No bits: not bound.
type Values = u64;
/// Bound to something other than an import.
const OTHER: Values = 1;
/// On some way here, what binds the name comes after every `*`, which would replace it.
const LAST: Values = 1 << 63;
/// Import number `n` of a name is bit `n + 1`.
const MAX_IMPORTS: usize = 62;

struct Tracked {
    name: Box<str>,
    imports: Vec<Import>,
}

#[derive(Clone)]
enum Binding<'a> {
    Other(&'a str),
    Import(Rc<str>, Import),
    Star(Arc<str>),
}

impl Binding<'_> {
    fn name(&self) -> Option<&str> {
        match self {
            Self::Other(name) => Some(name),
            Self::Import(name, _) => Some(name),
            Self::Star(_) => None,
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum ScopeKind {
    Module,
    Class,
    Function,
    Comprehension,
}

/// What each name may be at one place. Only names that are bound are kept, in order, so that a
/// small function in a file with many names stays small.
#[derive(Clone, Default)]
struct State(Vec<(usize, Values)>);

impl State {
    fn get(&self, at: usize) -> Values {
        let found = self.0.binary_search_by_key(&at, |&(name, _)| name);
        found.map_or(0, |found| self.0[found].1)
    }

    fn set(&mut self, at: usize, value: Values) {
        match self.0.binary_search_by_key(&at, |&(name, _)| name) {
            Ok(found) => self.0[found].1 = value,
            Err(place) => self.0.insert(place, (at, value)),
        }
    }

    fn add(&mut self, at: usize, value: Values) {
        self.set(at, self.get(at) | value);
    }

    /// Adds what the names may be on another way to the same place.
    fn join(&mut self, other: &State) {
        if self.0.len() == other.0.len() && self.0.iter().zip(&other.0).all(|(a, b)| a.0 == b.0) {
            for (own, other) in self.0.iter_mut().zip(&other.0) {
                own.1 |= other.1;
            }
            return;
        }
        let own = std::mem::take(&mut self.0);
        let mut others = other.0.iter().copied().peekable();
        for (at, value) in own {
            while let Some(before) = others.next_if(|&(other, _)| other < at) {
                self.0.push(before);
            }
            let same = others.next_if(|&(other, _)| other == at);
            self.0
                .push((at, value | same.map_or(0, |(_, value)| value)));
        }
        self.0.extend(others);
    }
}

#[derive(Clone)]
struct Scope {
    kind: ScopeKind,
    /// The values at the current statement.
    now: State,
    /// Every value the scope ever gives each name.
    ever: State,
    /// Names a nested function also assigns, by `global` or `nonlocal`.
    shared: FxHashSet<usize>,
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
    /// What each import statement binds.
    statements: FxHashMap<AstNodeId, Rc<[Binding<'a>]>>,
    scopes: Vec<Scope>,
    /// Functions to follow when the module's own statements are done.
    later: Vec<Later<'a>>,
    names: ImportedNamesBuilder,
    uses: UsedImports,
    /// The names behind what an identifier was found to be, as the same comes up often.
    found: FxHashMap<(usize, Values), Rc<FoundNames>>,
    /// Whether the file has a `global` or `nonlocal` statement at all.
    declares_outer: bool,
    /// A name has more imports than fit in [`Values`].
    exceeded: bool,
    steps: u32,
    interrupted: bool,
}

type FoundNames = (Meaning, Vec<InternedName>);

/// What [`resolve`] found out.
pub(crate) struct Resolved {
    pub(crate) names: ImportedNames,
    pub(crate) imports: PythonImports,
    /// Some names have more meanings than were followed.
    pub(crate) exceeded: bool,
}

/// `None` if the time for the file ran out.
pub(crate) fn resolve(
    ast: &NormalizedAst,
    targets: &ImportTargets,
    limits: &ParseLimits<'_>,
) -> Option<Resolved> {
    let mut resolver = Resolver {
        ast,
        targets,
        limits,
        index: FxHashMap::default(),
        tracked: Vec::new(),
        statements: FxHashMap::default(),
        scopes: Vec::new(),
        later: Vec::new(),
        names: ImportedNamesBuilder::default(),
        uses: UsedImports::default(),
        found: FxHashMap::default(),
        declares_outer: false,
        exceeded: false,
        steps: 0,
        interrupted: false,
    };
    resolver.track();
    let mut exports = PythonExports::default();
    let body = ast.child_ids(ast.root);
    if !resolver.statements.is_empty() {
        resolver.enter(ScopeKind::Module, body, &[]);
        resolver.walk_all(body);
        resolver.export(&mut exports);
        for function in std::mem::take(&mut resolver.later) {
            resolver.scopes.truncate(1);
            resolver.scopes.extend(function.around);
            resolver.walk_body(&function.body, &function.parameters);
        }
    }
    resolver.define(body, &mut exports);
    if resolver.interrupted {
        return None;
    }
    let uses = std::mem::take(&mut resolver.uses);
    Some(Resolved {
        names: resolver.names.finish(),
        imports: PythonImports { uses, exports },
        exceeded: resolver.exceeded,
    })
}

/// The name an import has if nothing is known about its module. `import *` only makes that a
/// guess, and none for a name that is Python's own or private.
pub(crate) fn name_alone(import: &Import) -> Option<FullName> {
    // A relative import keeps its dots until its place in the project is known, so `$X.f(...)`
    // finds `f` and `pkg.m.f(...)` does not.
    let text = match (&*import.module, &*import.path) {
        // What `.f` is read from.
        (module, "") => module.strip_suffix('.').unwrap_or(module).to_string(),
        (module, path) if module.ends_with('.') => format!("{module}{path}"),
        (module, path) => format!("{module}.{path}"),
    };
    if !import.star {
        return Some(FullName::sure(text));
    }
    is_guessable(&import.path).then(|| FullName::guess(text))
}

/// Whether `from m import *` may be thought to bring the first part of `path`, not knowing `m`.
pub(crate) fn is_guessable(path: &str) -> bool {
    let name = path.split('.').next().unwrap_or("");
    !name.starts_with('_') && BUILTINS.binary_search(&name).is_err()
}

/// The names of Python's `builtins` module, sorted.
const BUILTINS: &[&str] = &[
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BaseExceptionGroup",
    "BlockingIOError",
    "BrokenPipeError",
    "BufferError",
    "BytesWarning",
    "ChildProcessError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "Ellipsis",
    "EncodingWarning",
    "EnvironmentError",
    "Exception",
    "ExceptionGroup",
    "False",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "FutureWarning",
    "GeneratorExit",
    "IOError",
    "ImportError",
    "ImportWarning",
    "IndentationError",
    "IndexError",
    "InterruptedError",
    "IsADirectoryError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "None",
    "NotADirectoryError",
    "NotImplemented",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PendingDeprecationWarning",
    "PermissionError",
    "ProcessLookupError",
    "PythonFinalizationError",
    "RecursionError",
    "ReferenceError",
    "ResourceWarning",
    "RuntimeError",
    "RuntimeWarning",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SyntaxWarning",
    "SystemError",
    "SystemExit",
    "TabError",
    "TimeoutError",
    "True",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UnicodeWarning",
    "UserWarning",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
    "abs",
    "aiter",
    "all",
    "anext",
    "any",
    "ascii",
    "bin",
    "bool",
    "breakpoint",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "classmethod",
    "compile",
    "complex",
    "copyright",
    "credits",
    "delattr",
    "dict",
    "dir",
    "divmod",
    "enumerate",
    "eval",
    "exec",
    "exit",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "globals",
    "hasattr",
    "hash",
    "help",
    "hex",
    "id",
    "input",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "license",
    "list",
    "locals",
    "map",
    "max",
    "memoryview",
    "min",
    "next",
    "object",
    "oct",
    "open",
    "ord",
    "pow",
    "print",
    "property",
    "quit",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "setattr",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "vars",
    "zip",
];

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
                return Binding::Star(module);
            }
            let local = alias.as_deref().unwrap_or(&name);
            Binding::Import(local.into(), Import::name(module, name.as_str()))
        }
    };
    let imports = import_statement(ast, statement).into_iter();
    imports.map(bind).collect()
}

impl<'a> Resolver<'a> {
    /// Finds the names worth following: those an import binds, or every name if one is a `*`.
    fn track(&mut self) {
        let ast = self.ast;
        let mut star = false;
        for (at, node) in ast.nodes.iter().enumerate() {
            match node.kind {
                AstNodeKind::Import => {
                    let id = AstNodeId(at as u32);
                    let bindings = import_bindings(ast, id);
                    for binding in &bindings {
                        match binding {
                            Binding::Import(name, _) => self.track_name(name),
                            _ => star = true,
                        }
                    }
                    if !bindings.is_empty() {
                        self.statements.insert(id, bindings.into());
                    }
                }
                AstNodeKind::ControlJump => {
                    self.declares_outer |= matches!(
                        node.detail,
                        AstNodeDetail::Jump(JumpKind::Global | JumpKind::Nonlocal)
                    );
                }
                _ => {}
            }
        }
        if star {
            for node in &ast.nodes {
                if node.kind == AstNodeKind::Identifier {
                    self.track_name(ast.slice(node.span));
                }
            }
        }
    }

    fn track_name(&mut self, name: &str) {
        if !self.index.contains_key(name) {
            self.index.insert(name.into(), self.tracked.len());
            self.tracked.push(Tracked {
                name: name.into(),
                imports: Vec::new(),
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

    /// Which names a binding sets, and to what.
    fn apply(&mut self, binding: &Binding<'a>, mut set: impl FnMut(usize, Values)) {
        match binding {
            Binding::Other(name) => {
                if let Some(&at) = self.index.get(*name) {
                    set(at, OTHER | LAST);
                }
            }
            Binding::Import(name, import) => {
                if let Some(&at) = self.index.get(&**name)
                    && let Some(bit) = self.bit(at, || import.clone())
                {
                    set(at, bit | LAST);
                }
            }
            Binding::Star(module) => {
                for at in 0..self.tracked.len() {
                    if !self.tick() {
                        return;
                    }
                    let name = self.tracked[at].name.clone();
                    if let Some(bit) = self.bit(at, || Import::star(Arc::clone(module), name)) {
                        set(at, bit);
                    }
                }
            }
        }
    }

    /// The bit that stands for an import of a name.
    fn bit(&mut self, at: usize, import: impl FnOnce() -> Import) -> Option<Values> {
        let imports = &mut self.tracked[at].imports;
        let import = import();
        let number = match imports.iter().position(|known| *known == import) {
            Some(number) => number,
            None if imports.len() < MAX_IMPORTS => {
                imports.push(import);
                imports.len() - 1
            }
            None => {
                self.exceeded = true;
                return None;
            }
        };
        Some(2 << number)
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
            AstNodeKind::Assign | AstNodeKind::AugAssign | AstNodeKind::NamedExpr => {
                self.targets(children.first().copied(), out);
            }
            AstNodeKind::Loop if self.is_for(id) => {
                self.targets(children.first().copied(), out);
            }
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

    /// `name: type` without a value, which binds nothing.
    fn is_annotation(&self, id: AstNodeId) -> bool {
        let ast = self.ast;
        matches!(*ast.child_ids(id), [target, _] if {
            let after = ast.node(target).span.end as usize;
            ast.text[after..].trim_start().starts_with(':')
        })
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

    /// The bindings nested functions make here through `global` or `nonlocal`.
    fn outer_bindings(&self, id: AstNodeId, jump: JumpKind, out: &mut Vec<Binding<'a>>) {
        let ast = self.ast;
        let children = ast.child_ids(id);
        if ast.node(id).kind == AstNodeKind::FunctionDef
            && let Some(&body) = children.last()
        {
            let declared = self.declared(body, jump);
            if !declared.is_empty() {
                let mut own = Vec::new();
                self.bindings(body, &mut own);
                out.extend(
                    own.into_iter().filter(|binding| {
                        binding.name().is_some_and(|name| declared.contains(name))
                    }),
                );
            }
        }
        for &child in children {
            self.outer_bindings(child, jump, out);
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
            shared: FxHashSet::default(),
        };
        for parameter in parameters {
            if let Binding::Other(name) = parameter
                && let Some(&at) = self.index.get(*name)
            {
                scope.now.set(at, OTHER | LAST);
            }
        }
        scope.ever = scope.now.clone();
        let mut own = Vec::new();
        for &id in body {
            self.bindings(id, &mut own);
        }
        let mut elsewhere = FxHashSet::default();
        if self.declares_outer {
            if kind == ScopeKind::Function {
                for &id in body {
                    elsewhere.extend(self.declared(id, JumpKind::Global));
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
                for binding in outer {
                    self.apply(&binding, |at, value| {
                        scope.ever.add(at, value);
                        scope.shared.insert(at);
                    });
                }
            }
        }
        for binding in own {
            if binding.name().is_some_and(|name| elsewhere.contains(name)) {
                continue;
            }
            self.apply(&binding, |at, value| scope.ever.add(at, value));
        }
        self.scopes.push(scope);
    }

    /// What `at` may be in the current statement.
    fn lookup(&self, at: usize) -> Values {
        // Whether the scopes further out are where they were when this code was reached.
        let mut current = true;
        for (depth, scope) in self.scopes.iter().enumerate().rev() {
            if scope.kind == ScopeKind::Class && depth + 1 != self.scopes.len() {
                continue;
            }
            let bound = scope.ever.get(at) != 0;
            let in_order = current || (scope.kind == ScopeKind::Module && scope.now.get(at) != 0);
            let values = if in_order && !scope.shared.contains(&at) {
                scope.now.get(at)
            } else {
                scope.ever.get(at)
            };
            if scope.kind == ScopeKind::Module
                || (bound && (scope.kind != ScopeKind::Class || values != 0))
            {
                return values;
            }
            current &= scope.kind != ScopeKind::Function;
        }
        0
    }

    /// Binds names in order. `replace` is false if it may not come to that.
    fn bind_all(&mut self, bindings: &[Binding<'a>], replace: bool) {
        for binding in bindings {
            let star = matches!(binding, Binding::Star(_));
            let mut now = std::mem::take(&mut self.scope().now);
            self.apply(binding, |at, value| match (replace, star) {
                (true, false) => now.set(at, value),
                // The module may not have the name, which then stays what it was.
                (true, true) => now.set(at, now.get(at) & !LAST | value),
                (false, _) => now.add(at, value),
            });
            self.scope().now = now;
        }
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
            AstNodeKind::Attribute => {
                let &[base, attribute] = children else {
                    return self.walk_all(children);
                };
                let mut first = base;
                while ast.node(first).kind == AstNodeKind::Attribute
                    && let Some(&inner) = ast.child_ids(first).first()
                {
                    first = inner;
                }
                let attribute = ast.node_text(attribute);
                if ast.node(first).kind != AstNodeKind::Identifier
                    && !self.uses.attributes.contains(attribute)
                {
                    self.uses.attributes.insert(attribute.into());
                }
                self.walk(base);
            }
            AstNodeKind::KeywordArg => {
                self.walk_all(children.get(1..).unwrap_or_default());
            }
            AstNodeKind::Import => {
                if let Some(bindings) = self.statements.get(&id).cloned() {
                    self.bind_all(&bindings, true);
                    self.use_modules(id);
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
                if ends {
                    // Nothing after this in the block runs, so it adds nothing where paths meet.
                    self.scope().now = State::default();
                }
            }
            AstNodeKind::Assign | AstNodeKind::NamedExpr => {
                self.walk_all(children.get(1..).unwrap_or_default());
                if let Some(&target) = children.first()
                    && !(node.kind == AstNodeKind::Assign && self.is_annotation(id))
                {
                    self.assign(target);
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
                let mut now = std::mem::take(&mut self.scope().now);
                for name in names {
                    self.apply(&name, |at, _| now.set(at, 0));
                }
                self.scope().now = now;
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
                self.enter(ScopeKind::Class, body, &parameters);
                self.walk_all(body);
                self.scopes.pop();
                self.assign(*name);
            }
            AstNodeKind::Comprehension if node.detail == AstNodeDetail::None => {
                self.walk_comprehension(id, children);
            }
            AstNodeKind::If => self.walk_if(children),
            AstNodeKind::Loop => self.walk_loop(id, children),
            AstNodeKind::Try => self.walk_try(children),
            _ if self.is_type_alias(id) => {
                self.walk_all(&children[1..]);
                self.assign(children[0]);
            }
            _ if self.is_case(id) => {
                let before = self.scope().now.clone();
                let mut captured = Vec::new();
                self.captures(children[0], &mut captured);
                self.bind_all(&captured, true);
                self.walk_all(&children[1..]);
                self.join(&before);
            }
            _ => self.walk_all(children),
        }
    }

    /// Walks what a target reads, then binds the names it writes.
    fn assign(&mut self, target: AstNodeId) {
        let mut names = Vec::new();
        self.targets(Some(target), &mut names);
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
        self.bind_all(&names, true);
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
            self.bind_all(&names, true);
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
        self.bind_all(&names, false);
    }

    fn walk_if(&mut self, children: &[AstNodeId]) {
        let detail = |id: AstNodeId| self.ast.node(id).detail;
        let is_else = |&id: &AstNodeId| detail(id) == AstNodeDetail::Clause(ClauseKind::Else);
        let exhaustive = children.last().is_some_and(is_else);
        let [condition, then, clauses @ ..] = children else {
            return self.walk_all(children);
        };
        self.walk(*condition);
        let mut before = self.scope().now.clone();
        let mut after = State::default();
        self.walk(*then);
        after.join(&self.scope().now);
        for &clause in clauses {
            self.scope().now.clone_from(&before);
            let parts = self.ast.child_ids(clause);
            if let [condition, _] = parts {
                self.walk(*condition);
                before.clone_from(&self.scope().now);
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
        let mut names = Vec::new();
        for &child in children {
            self.bindings(child, &mut names);
        }
        let (target, rest) = match children {
            [target, iterable, rest @ ..] if self.is_for(id) => {
                self.walk(*iterable);
                (Some(*target), rest)
            }
            _ => (None, children),
        };
        let before = self.scope().now.clone();
        self.bind_all(&names, false);
        if let Some(target) = target {
            self.assign(target);
        }
        for &part in rest {
            if self.ast.node(part).kind == AstNodeKind::Else {
                // It may run without the body.
                self.join(&before);
            }
            self.walk(part);
        }
        self.join(&before);
        // `break` leaves with whatever the body has bound so far.
        let mut names = Vec::new();
        self.bindings(id, &mut names);
        self.bind_all(&names, false);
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
        let mut names = Vec::new();
        self.bindings(body, &mut names);
        std::mem::swap(&mut self.scope().now, &mut failed);
        self.bind_all(&names, false);
        std::mem::swap(&mut self.scope().now, &mut failed);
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
            let after = self.scope().now.clone();
            self.join(&failed);
            self.walk_all(ast.child_ids(last));
            self.scope().now = after;
            let mut names = Vec::new();
            self.bindings(last, &mut names);
            self.bind_all(&names, true);
        }
    }

    fn use_name(&mut self, id: AstNodeId) {
        let ast = self.ast;
        let Some(&at) = self.index.get(ast.node_text(id)) else {
            return;
        };
        let values = self.lookup(at);
        if values & !(OTHER | LAST) == 0 {
            return;
        }
        let found = match self.found.get(&(at, values)) {
            Some(found) => Rc::clone(found),
            None => {
                let meaning = self.meaning(at, values);
                let names = meaning.names("", self.targets, name_alone);
                let names = names.iter().map(|name| self.names.intern(name));
                let found = Rc::new((meaning, names.collect()));
                self.found.insert((at, values), Rc::clone(&found));
                found
            }
        };
        let (meaning, names) = &*found;
        for &name in names {
            self.names.insert(id, name);
        }
        // `name.a.b`: a module of the project may pass on what it imported.
        let mut attributes = String::new();
        let mut inner = id;
        while let Some(outer) = ast.node(inner).parent
            && ast.node(outer).kind == AstNodeKind::Attribute
            && let [base, attribute] = *ast.child_ids(outer)
            && base == inner
        {
            if !attributes.is_empty() {
                attributes.push('.');
            }
            attributes.push_str(ast.node_text(attribute));
            for name in self.targets.get(meaning, &attributes).unwrap_or_default() {
                let name = self.names.intern(name);
                self.names.insert(outer, name);
            }
            inner = outer;
        }
        self.uses.add(meaning, &attributes);
    }

    /// The modules an import statement names.
    fn use_modules(&mut self, statement: AstNodeId) {
        let ast = self.ast;
        let modules: Vec<_> = match ast.node_text(statement).starts_with("from") {
            true => ast.child_ids(statement).iter().take(1).collect(),
            false => ast.child_ids(statement).iter().collect(),
        };
        let imports = import_statement(ast, statement);
        for (&&node, import) in modules.iter().zip(&imports) {
            let (level, module) = match import {
                PyImport::Module { module, .. } => (0, module.as_str()),
                PyImport::From { level, module, .. } => (*level, module.as_deref().unwrap_or("")),
            };
            let module = Arc::from(".".repeat(level) + module);
            let import = Import::module(module);
            let meaning = Meaning::of(import.clone());
            for name in meaning.names("", self.targets, name_alone) {
                let name = self.names.intern(&name);
                for node in written_module(ast, node) {
                    self.names.insert_in_import(node, name);
                }
            }
            self.uses.modules.insert(import);
        }
    }

    fn meaning(&self, at: usize, values: Values) -> Meaning {
        let imports = self.tracked[at].imports.iter().enumerate();
        Meaning {
            imports: imports
                .filter(|(number, _)| values & (2 << number) != 0)
                .map(|(_, import)| import.clone())
                .collect(),
            own: values & OTHER != 0,
            replaced: values & LAST == 0,
        }
    }

    /// The imports the module's top level ends with.
    fn export(&self, exports: &mut PythonExports) {
        for (at, tracked) in self.tracked.iter().enumerate() {
            let meaning = self.meaning(at, self.lookup(at));
            // What only a `*` may bring is asked for when it is needed.
            if meaning.imports.iter().any(|import| !import.star)
                || (meaning.own && !meaning.imports.is_empty())
            {
                exports.imported.push((tracked.name.clone(), meaning));
            }
        }
        exports.imported.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }

    /// The other names of the module's top level, `__all__` and `import *`.
    fn define(&self, body: &[AstNodeId], exports: &mut PythonExports) {
        let ast = self.ast;
        let mut bindings = Vec::new();
        for &id in body {
            self.bindings(id, &mut bindings);
            if self.declares_outer {
                self.outer_bindings(id, JumpKind::Global, &mut bindings);
            }
        }
        let mut lists = 0;
        for binding in bindings {
            match binding {
                Binding::Other("__all__") => lists += 1,
                Binding::Other(name) => exports.defined.push(name_hash(name)),
                Binding::Star(module) => {
                    exports.stars.retain(|known| *known != module);
                    exports.stars.push(module);
                }
                Binding::Import(..) => {}
            }
        }
        exports.defined.sort_unstable();
        exports.defined.dedup();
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
            exports.all = match listed {
                Some(names) if lists == 1 && !ast.text.contains("__all__.") => {
                    DunderAll::Listed(names)
                }
                _ => DunderAll::Unknown,
            };
        }
    }
}

/// The module in `from m import x`, or in one entry of `import a, b as c`. A metavariable binds
/// the whole of a dotted name, and what is inside if that is a single part.
fn written_module(ast: &NormalizedAst, mut id: AstNodeId) -> impl Iterator<Item = AstNodeId> {
    if let [name, alias] = *ast.child_ids(id)
        && ast.node(name).kind == AstNodeKind::Import
        && ast.node(alias).kind == AstNodeKind::Identifier
    {
        id = name;
    }
    let only = match *ast.child_ids(id) {
        [only] => Some(only),
        _ => None,
    };
    [id].into_iter().chain(only)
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
