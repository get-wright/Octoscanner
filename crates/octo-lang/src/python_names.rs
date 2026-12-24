//! What a Python name means where it is used, according to the imports that reach it.
//!
//! Python decides per scope: a name bound anywhere in a function is local to it. Within a scope
//! the statements are followed in order, so `f = None` after `from a import f` ends the import,
//! while an import in one branch leaves a name that may be either. A function body runs later:
//! it sees the module as it is in the end, and every value the functions around it ever give a
//! name.
//!
//! An import is written here as `module:attributes`: `from a.b import c` binds `c` to `a.b:c`
//! and `import a.b as z` binds `z` to `a.b:`. A relative module keeps its dots. A name that
//! `from a.b import *` may bring is `a.b*c`.

use crate::names::{KnownNames, dotted, name_hash};
use crate::python_index::{is_builtin_exception, is_python_builtin};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ClauseKind, ContainerKind, ImportedNames, JumpKind,
    LiteralKind, NormalizedAst, string_literal_parts,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeSet;

/// What a module makes available and uses of others, without positions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PythonImports {
    /// Every imported name the file uses, with the attributes read from it.
    pub(crate) uses: BTreeSet<Box<str>>,
    pub(crate) exports: PythonExports,
}

/// The names a module has at its top level.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PythonExports {
    /// Names bound by an import, with everything they may be. Sorted by name.
    pub(crate) imported: Vec<(Box<str>, Vec<Box<str>>)>,
    /// The modules of `from m import *`.
    pub(crate) stars: Vec<Box<str>>,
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
    pub(crate) fn imports(&self, name: &str) -> Option<&[Box<str>]> {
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

/// Bit 0 of a [`Values`]: bound to something other than an import. Bit `n + 1` stands for the
/// name's import number `n`. No bits: not bound.
type Values = u64;
const OTHER: Values = 1;
const MAX_IMPORTS: usize = 63;

struct Tracked<'a> {
    name: &'a str,
    imports: Vec<String>,
    /// The bits of imports by `*`, which count only for a name nothing else binds.
    stars: Values,
}

enum Binding<'a> {
    Other(&'a str),
    Import(&'a str, String),
    Star(String),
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
    known: &'a KnownNames,
    index: FxHashMap<&'a str, usize>,
    tracked: Vec<Tracked<'a>>,
    scopes: Vec<Scope>,
    /// Functions to follow when the module's own statements are done.
    later: Vec<Later<'a>>,
    names: ImportedNames,
    uses: BTreeSet<Box<str>>,
    /// Whether the file has a `global` or `nonlocal` statement at all.
    declares_outer: bool,
}

pub(crate) fn resolve(ast: &NormalizedAst, known: &KnownNames) -> (ImportedNames, PythonImports) {
    let mut resolver = Resolver {
        ast,
        known,
        index: FxHashMap::default(),
        tracked: Vec::new(),
        scopes: Vec::new(),
        later: Vec::new(),
        names: ImportedNames::default(),
        uses: BTreeSet::new(),
        declares_outer: false,
    };
    let any_import = resolver.track();
    let mut exports = PythonExports::default();
    let body = ast.child_ids(ast.root);
    if any_import {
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
    resolver.names.finish();
    let imports = PythonImports {
        uses: resolver.uses,
        exports,
    };
    (resolver.names, imports)
}

/// The names an `import` statement binds.
fn import_bindings(ast: &NormalizedAst, statement: AstNodeId) -> Vec<Binding<'_>> {
    let text = |id| ast.node_text(id);
    let path = |id: AstNodeId| -> String {
        // `[prefix, name?]` or `[parts...]`
        let mut out = String::new();
        let mut pending = vec![id];
        while let Some(id) = pending.pop() {
            match ast.node(id).kind {
                AstNodeKind::Identifier => {
                    if !out.is_empty() && !out.ends_with('.') {
                        out.push('.');
                    }
                    out.push_str(text(id));
                }
                _ if ast.child_ids(id).is_empty() => {
                    out.extend(text(id).chars().filter(|&c| c == '.'));
                }
                _ => pending.extend(ast.child_ids(id).iter().rev()),
            }
        }
        out
    };
    // `name as alias`, or a dotted name.
    let entry = |id: AstNodeId| match *ast.child_ids(id) {
        [name, alias] if ast.node(name).kind == AstNodeKind::Import => {
            (path(name), Some(text(alias)))
        }
        _ => (path(id), None),
    };
    let children = ast.child_ids(statement);
    let Some(after_from) = after_keyword(text(statement), "from") else {
        return children
            .iter()
            .filter_map(|&id| match entry(id) {
                (module, Some(alias)) => Some(Binding::Import(alias, format!("{module}:"))),
                (_, None) => {
                    let first = text(*ast.child_ids(id).first()?);
                    Some(Binding::Import(first, format!("{first}:")))
                }
            })
            .collect();
    };
    if after_from.trim_start().starts_with("__future__") {
        return Vec::new();
    }
    let Some((&module, entries)) = children.split_first() else {
        return Vec::new();
    };
    let module = path(module);
    entries
        .iter()
        .filter_map(|&id| {
            if text(id) == "*" {
                return Some(Binding::Star(module.clone()));
            }
            let (name, alias) = entry(id);
            let local = match alias {
                Some(alias) => alias,
                None => text(*ast.child_ids(id).first()?),
            };
            Some(Binding::Import(local, format!("{module}:{name}")))
        })
        .collect()
}

fn after_keyword<'t>(text: &'t str, keyword: &str) -> Option<&'t str> {
    text.strip_prefix(keyword)
        .filter(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

fn is_import_statement(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let node = ast.node(id);
    let text = ast.node_text(id);
    node.kind == AstNodeKind::Import
        && node
            .parent
            .is_none_or(|p| ast.node(p).kind != AstNodeKind::Import)
        && (after_keyword(text, "from").is_some() || after_keyword(text, "import").is_some())
}

impl<'a> Resolver<'a> {
    /// Finds the names worth following: those an import binds, or every name if one is a `*`.
    fn track(&mut self) -> bool {
        let mut any = false;
        let mut star = false;
        for (at, node) in self.ast.nodes.iter().enumerate() {
            match node.kind {
                AstNodeKind::Import if is_import_statement(self.ast, AstNodeId(at as u32)) => {
                    for binding in import_bindings(self.ast, AstNodeId(at as u32)) {
                        any = true;
                        match binding {
                            Binding::Import(name, _) => self.track_name(name),
                            _ => star = true,
                        }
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
            for node in &self.ast.nodes {
                if node.kind == AstNodeKind::Identifier {
                    self.track_name(self.ast.slice(node.span));
                }
            }
        }
        any
    }

    fn track_name(&mut self, name: &'a str) {
        let tracked = &mut self.tracked;
        self.index.entry(name).or_insert_with(|| {
            tracked.push(Tracked {
                name,
                imports: Vec::new(),
                stars: 0,
            });
            tracked.len() - 1
        });
    }

    /// Which names a binding sets, and to what.
    fn apply(&mut self, binding: Binding<'a>, mut set: impl FnMut(usize, Values)) {
        match binding {
            Binding::Other(name) => {
                if let Some(&at) = self.index.get(name) {
                    set(at, OTHER);
                }
            }
            Binding::Import(name, target) => {
                if let Some(&at) = self.index.get(name)
                    && let Some(bit) = self.tracked[at].import(target, false)
                {
                    set(at, bit);
                }
            }
            Binding::Star(module) => {
                for at in 0..self.tracked.len() {
                    let name = self.tracked[at].name;
                    if name.starts_with('_')
                        || is_python_builtin(name)
                        || is_builtin_exception(name)
                    {
                        continue;
                    }
                    if let Some(bit) = self.tracked[at].import(format!("{module}*{name}"), true) {
                        set(at, bit);
                    }
                }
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
                if is_import_statement(ast, id) {
                    out.extend(import_bindings(ast, id));
                }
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
                out.extend(own.into_iter().filter(|binding| match binding {
                    Binding::Other(name) | Binding::Import(name, _) => declared.contains(name),
                    Binding::Star(_) => false,
                }));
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
                && let Some(&at) = self.index.get(name)
            {
                scope.now.set(at, OTHER);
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
                    self.apply(binding, |at, value| {
                        scope.ever.add(at, value);
                        scope.shared.insert(at);
                    });
                }
            }
        }
        for binding in own {
            if let Binding::Other(name) | Binding::Import(name, _) = &binding
                && elsewhere.contains(name)
            {
                continue;
            }
            self.apply(binding, |at, value| scope.ever.add(at, value));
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
                let stars = self.tracked[at].stars;
                return if values & !stars != 0 {
                    values & !stars
                } else {
                    values
                };
            }
            current &= scope.kind != ScopeKind::Function;
        }
        0
    }

    fn bind_all(&mut self, bindings: Vec<Binding<'a>>, replace: bool) {
        for binding in bindings {
            // `*` may not include a name an earlier `*` does.
            let replace = replace && !matches!(binding, Binding::Star(_));
            let mut now = std::mem::take(&mut self.scope().now);
            self.apply(binding, |at, value| match replace {
                true => now.set(at, value),
                false => now.add(at, value),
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
        let ast = self.ast;
        let node = ast.node(id);
        let children = ast.child_ids(id);
        match node.kind {
            AstNodeKind::Identifier => self.use_name(id),
            AstNodeKind::Attribute => {
                if let Some(&base) = children.first() {
                    self.walk(base);
                }
            }
            AstNodeKind::KeywordArg => {
                self.walk_all(children.get(1..).unwrap_or_default());
            }
            AstNodeKind::Import => {
                if is_import_statement(ast, id) {
                    self.bind_all(import_bindings(ast, id), true);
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
                if let Some(&target) = children.first() {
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
                    self.apply(name, |at, _| now.set(at, 0));
                }
                self.scope().now = now;
            }
            AstNodeKind::FunctionDef => self.walk_function(children),
            AstNodeKind::Lambda => self.walk_lambda(children),
            AstNodeKind::ClassDef => {
                let [name, bases @ .., body] = children else {
                    return;
                };
                self.walk_all(bases);
                let body = std::slice::from_ref(body);
                self.enter(ScopeKind::Class, body, &[]);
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
            _ if self.is_case(id) => {
                let before = self.scope().now.clone();
                let mut captured = Vec::new();
                self.captures(children[0], &mut captured);
                self.bind_all(captured, true);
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
        self.bind_all(names, true);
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
                parameters = self.parameters(part);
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
            self.bind_all(names, true);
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
        self.bind_all(names, false);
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
        if self.is_for(id)
            && let [target, iterable, rest @ ..] = children
        {
            self.walk(*iterable);
            let before = self.scope().now.clone();
            self.bind_all(names, false);
            self.assign(*target);
            self.walk_all(rest);
            self.join(&before);
        } else {
            let before = self.scope().now.clone();
            self.bind_all(names, false);
            self.walk_all(children);
            self.join(&before);
        }
        // `break` leaves with whatever the body has bound so far.
        let mut names = Vec::new();
        self.bindings(id, &mut names);
        self.bind_all(names, false);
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
        self.bind_all(names, false);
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
            self.bind_all(names, true);
        }
    }

    fn use_name(&mut self, id: AstNodeId) {
        let ast = self.ast;
        let Some(&at) = self.index.get(ast.node_text(id)) else {
            return;
        };
        let values = self.lookup(at);
        for number in 0..self.tracked[at].imports.len() {
            if values & (2 << number) == 0 {
                continue;
            }
            let mut name = self.tracked[at].imports[number].clone();
            self.record(id, &name, true);
            // `name.a.b`: a module of the project may pass on what it imported.
            let mut inner = id;
            while let Some(outer) = ast.node(inner).parent
                && ast.node(outer).kind == AstNodeKind::Attribute
                && let [base, attribute] = *ast.child_ids(outer)
                && base == inner
            {
                if !name.ends_with(':') {
                    name.push('.');
                }
                name.push_str(ast.node_text(attribute));
                self.record(outer, &name, false);
                inner = outer;
            }
            if !self.uses.contains(name.as_str()) {
                self.uses.insert(name.into());
            }
        }
    }

    fn record(&mut self, id: AstNodeId, import: &str, itself: bool) {
        match self.known.get(import) {
            Some(names) => {
                for name in names {
                    self.names.insert(id, name);
                }
            }
            None if itself => self.names.insert(id, &dotted(import)),
            None => {}
        }
    }

    /// The imports the module's top level ends with.
    fn export(&self, exports: &mut PythonExports) {
        for (at, tracked) in self.tracked.iter().enumerate() {
            let values = self.lookup(at) & !tracked.stars;
            let names: Vec<Box<str>> = tracked
                .imports
                .iter()
                .enumerate()
                .filter(|(number, _)| values & (2 << number) != 0)
                .map(|(_, import)| import.as_str().into())
                .collect();
            if !names.is_empty() {
                exports.imported.push((tracked.name.into(), names));
            }
        }
        exports.imported.sort_unstable();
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
                Binding::Star(module) => exports.stars.push(module.into()),
                Binding::Import(..) => {}
            }
        }
        exports.defined.sort_unstable();
        exports.defined.dedup();
        exports.stars.sort_unstable();
        exports.stars.dedup();
        if lists > 0 {
            let listed = body.iter().find_map(|&id| match *ast.child_ids(id) {
                [target, value]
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

impl Tracked<'_> {
    /// The bit that stands for an import, or `None` for a name with too many of them.
    fn import(&mut self, target: String, star: bool) -> Option<Values> {
        let number = match self.imports.iter().position(|known| *known == target) {
            Some(number) => number,
            None if self.imports.len() < MAX_IMPORTS => {
                self.imports.push(target);
                self.imports.len() - 1
            }
            None => return None,
        };
        let bit = 2 << number;
        if star {
            self.stars |= bit;
        }
        Some(bit)
    }
}

fn string_list(ast: &NormalizedAst, id: AstNodeId) -> Option<Vec<Box<str>>> {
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
