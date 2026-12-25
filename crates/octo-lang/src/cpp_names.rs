//! What a C++ name means where it is used, according to `using` declarations and directives,
//! namespace aliases and the namespaces the file opens itself.
//!
//! A name is looked up from the innermost block outwards, as C++ does. Only what the file
//! itself shows is known: after `using namespace std;`, a name nothing here declares may be from
//! `std` or from a header, so it is recorded as a guess that may be the project's own.
//!
//! A class also has the members of its base classes, as far as the text shows them. That text is
//! the file itself for search rules, and the file with its headers filled in for taint rules.
//!
//! Not followed: overloads, bases that are not in the text, `using T = std::string;` and
//! `typedef`, which name a type without importing it.

use crate::ParseLimits;
use crate::c_family::is_linkage_spec;
use crate::cpp_cfg::{is_template_decl, strip_template_args};
use crate::cpp_index::is_builtin_type_word;
use crate::names::{Meanings, ResolvedNames};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, FullName, ImportedNamesBuilder, LoopKind,
    NormalizedAst, without_std_prefix,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::rc::Rc;

/// `None` if the time for the file ran out.
pub(crate) fn resolve(ast: &NormalizedAst, limits: &ParseLimits<'_>) -> Option<ResolvedNames> {
    let mut resolver = Resolver {
        ast,
        scopes: vec![Scope::default()],
        around: vec![0],
        by_path: FxHashMap::default(),
        members: FxHashMap::default(),
        names: ImportedNamesBuilder::default(),
        noted: 0,
    };
    resolver.by_path.insert(String::new(), 0);
    for &id in ast.child_ids(ast.root) {
        if limits.interrupted() {
            return None;
        }
        resolver.walk(id);
    }
    Some(ResolvedNames {
        meanings: Meanings::default(),
        exceeded: resolver.is_full(),
        names: resolver.names.finish(),
        facts: None,
    })
}

fn is_namespace(text: &str) -> bool {
    let text = text.strip_prefix("inline").map_or(text, str::trim_start);
    text.strip_prefix("namespace")
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// A namespace, a class, a function or a block.
#[derive(Default)]
struct Scope<'a> {
    /// The full name of a namespace, with dots; empty for anything else.
    path: String,
    declared: FxHashSet<&'a str>,
    /// Those of a class, which the bodies of its functions share.
    members: Rc<FxHashSet<&'a str>>,
    /// Names that stand for another: by `using a::b` and `namespace x = a::b`.
    aliases: FxHashMap<&'a str, Vec<FullName>>,
    /// The namespaces of `using namespace`.
    directives: Vec<String>,
    /// It holds the parameters of a template and nothing else: the template itself is declared in
    /// the scope around.
    is_template: bool,
}

struct Resolver<'a> {
    ast: &'a NormalizedAst,
    /// All scopes so far. The first is the global one.
    scopes: Vec<Scope<'a>>,
    /// Those around the current node, innermost last.
    around: Vec<usize>,
    /// The namespaces, which can be opened again.
    by_path: FxHashMap<String, usize>,
    /// The members of each class, for functions defined outside it.
    members: FxHashMap<&'a str, Rc<FxHashSet<&'a str>>>,
    names: ImportedNamesBuilder,
    /// How much was noted so far: names, members, and the letters of namespaces. A few lines can
    /// make that much: every name may be from each `using namespace`, and a class has all members
    /// of its bases.
    noted: usize,
}

/// Adds what another `using` brings to the names of something. The arguments choose between two
/// functions.
fn add_overloads(known: &mut Vec<FullName>, mut more: Vec<FullName>) {
    more.retain(|name| known.iter().all(|known| known.text != name.text));
    let is_another = !known.is_empty() && more.iter().any(|name| !name.passed_on);
    known.extend(more);
    if is_another {
        known.iter_mut().for_each(|name| name.or_own = true);
    }
}

/// How many names something can have on its way through namespaces that pass it on.
const MAX_NAMES: usize = 32;

impl Scope<'_> {
    /// What `name` is if this scope has it: its name in a namespace, and those that it is passed
    /// on from. None of them for a name that is only this file's.
    fn names(&self, name: &str) -> Option<Vec<FullName>> {
        let is_declared = self.declared.contains(name) || self.members.contains(name);
        let passed_on = self.aliases.get(name);
        if !is_declared && passed_on.is_none() {
            return None;
        }
        let own = (!self.path.is_empty()).then(|| FullName {
            passed_on: !is_declared,
            ..FullName::sure(format!("{}.{name}", self.path))
        });
        let passed_on = passed_on.into_iter().flatten().map(|from| FullName {
            // It may be the overload declared here.
            or_own: from.or_own || is_declared,
            ..from.clone()
        });
        Some(own.into_iter().chain(passed_on).collect())
    }
}

/// How much is noted for one file, about four times for each node it can have.
const MAX_NOTED: usize = 1_000_000;

impl<'a> Resolver<'a> {
    fn is_full(&self) -> bool {
        self.noted > MAX_NOTED
    }

    /// The scope that declarations go to.
    fn scope(&mut self) -> &mut Scope<'a> {
        let holds_more = |at: &&usize| !self.scopes[**at].is_template;
        let at = self.around.iter().rev().find(holds_more);
        &mut self.scopes[at.copied().unwrap_or(0)]
    }

    /// The scopes around the current node, innermost first.
    fn around(&self) -> impl Iterator<Item = &Scope<'a>> {
        self.around.iter().rev().map(|&at| &self.scopes[at])
    }

    /// Opens a class, a function or a block that declares these names.
    fn open(&mut self, declared: FxHashSet<&'a str>) {
        self.around.push(self.scopes.len());
        self.scopes.push(Scope {
            declared,
            ..Scope::default()
        });
    }

    fn open_class(&mut self, members: Rc<FxHashSet<&'a str>>) {
        self.open(FxHashSet::default());
        self.scope().members = members;
    }

    /// The full names that `name` may have here. None if it has no other than what is written.
    fn lookup(&self, name: &str) -> Vec<FullName> {
        if let Some(names) = self.around().find_map(|scope| scope.names(name)) {
            return names;
        }
        let (mut known, mut guesses) = (Vec::new(), Vec::new());
        for directive in self.around().flat_map(|scope| &scope.directives) {
            if let Some(names) = self
                .namespace(directive)
                .and_then(|space| space.names(name))
            {
                add_overloads(&mut known, names);
                continue;
            }
            // `std` in `std::string` is `std` itself.
            if directive.split('.').next() == Some(name) {
                return Vec::new();
            }
            let guess = FullName::guess(format!("{directive}.{name}"));
            guesses.push(FullName {
                or_own: true,
                ..guess
            });
        }
        if known.is_empty() { guesses } else { known }
    }

    fn namespace(&self, path: &str) -> Option<&Scope<'a>> {
        Some(&self.scopes[*self.by_path.get(path)?])
    }

    /// The full names of `space::name`, where `spaces` are those of `space`.
    fn members(&self, spaces: &[FullName], name: &str) -> Vec<FullName> {
        let mut names: Vec<FullName> = Vec::new();
        for space in spaces {
            let known = self.namespace(&space.text).and_then(|s| s.names(name));
            let written = || vec![FullName::sure(format!("{}.{name}", space.text))];
            for member in known.unwrap_or_else(written) {
                if names.iter().all(|known| known.text != member.text) {
                    names.push(FullName {
                        certain: member.certain && space.certain,
                        or_own: member.or_own || space.or_own,
                        ..member
                    });
                }
            }
        }
        // The last ones are where it comes from.
        names.drain(..names.len().saturating_sub(MAX_NAMES));
        names
    }

    /// The full names of `a::b::c`, written in a `using` or a namespace alias.
    fn full_names(&self, text: &str) -> Vec<FullName> {
        let text = text.trim();
        let mut parts = text
            .split("::")
            .map(strip_template_args)
            .filter(|part| !part.is_empty());
        let Some(first) = parts.next() else {
            return Vec::new();
        };
        let mut names = match text.starts_with("::") {
            true => Vec::new(),
            false => self.lookup(first),
        };
        // `using boost::x` after `using namespace std` is what it says.
        names.retain(|name| name.certain);
        if names.is_empty() {
            names.push(FullName::sure(first));
        }
        parts.fold(names, |names, part| self.members(&names, part))
    }

    fn walk_all(&mut self, ids: &[AstNodeId]) {
        for &id in ids {
            self.walk(id);
        }
    }

    fn walk_block(&mut self, ids: &[AstNodeId]) {
        self.open(FxHashSet::default());
        self.walk_all(ids);
        self.around.pop();
    }

    fn walk(&mut self, id: AstNodeId) {
        if self.is_full() {
            return;
        }
        let ast = self.ast;
        let node = ast.node(id);
        let children = ast.child_ids(id);
        match node.kind {
            AstNodeKind::Identifier => self.use_name(id),
            AstNodeKind::Attribute if ast.op_text(id) == "::" => self.use_path(id),
            AstNodeKind::Attribute => self.walk_all(&children[..children.len().min(1)]),
            AstNodeKind::Import => self.using(id),
            AstNodeKind::Goto | AstNodeKind::Operator => {}
            AstNodeKind::Label => self.walk_all(children.get(1..).unwrap_or_default()),
            AstNodeKind::PreprocDirective => {
                let text = ast.node_text(id);
                if text.starts_with("#define") {
                    if let Some(&name) = children.first() {
                        self.scopes[0].declared.insert(ast.node_text(name));
                    }
                } else {
                    self.walk_all(children);
                }
            }
            AstNodeKind::FunctionDef => self.walk_function(children),
            AstNodeKind::ClassDef => self.walk_class(children),
            AstNodeKind::Declaration
            | AstNodeKind::AmbiguousDeclOrCtor
            | AstNodeKind::Parameter => self.declaration(children),
            AstNodeKind::Block | AstNodeKind::If | AstNodeKind::Switch | AstNodeKind::Except => {
                self.walk_block(children)
            }
            AstNodeKind::Loop => self.walk_loop(id, children),
            AstNodeKind::Lambda => {
                self.open(FxHashSet::default());
                for &part in children {
                    match ast.node(part).kind {
                        // `[x, y = f()](int z) { ... }`
                        AstNodeKind::Container => {
                            for &inner in ast.child_ids(part) {
                                match *ast.child_ids(inner) {
                                    [name, value] => {
                                        self.walk(value);
                                        self.declare(name);
                                    }
                                    _ => self.walk(inner),
                                }
                            }
                        }
                        AstNodeKind::Block => self.walk_all(ast.child_ids(part)),
                        _ => self.walk(part),
                    }
                }
                self.around.pop();
            }
            AstNodeKind::Container => self.walk_container(id, children),
            _ => self.walk_all(children),
        }
    }

    fn walk_container(&mut self, id: AstNodeId, children: &[AstNodeId]) {
        let ast = self.ast;
        let text = ast.node_text(id);
        match ast.node(id).detail {
            AstNodeDetail::Container(ContainerKind::StructField) => self.declaration(children),
            // `.name = value`
            AstNodeDetail::Container(ContainerKind::Pair) => {
                self.walk_all(children.get(1..).unwrap_or_default());
            }
            AstNodeDetail::Container(ContainerKind::Other) if is_namespace(text) => {
                self.walk_namespace(text, children);
            }
            AstNodeDetail::Container(ContainerKind::Other) if text.starts_with("using ") => {
                if let Some((&name, target)) = children.split_first() {
                    self.walk_all(target);
                    self.declare(name);
                }
            }
            AstNodeDetail::Container(ContainerKind::Other) if text.starts_with("typedef") => {
                self.declaration(children);
            }
            AstNodeDetail::Container(ContainerKind::Other) if text.starts_with("enum") => {
                for name in self.enumerators(id) {
                    self.scope().declared.insert(name);
                }
            }
            AstNodeDetail::Container(ContainerKind::Other) if is_template_decl(ast, id) => {
                let [parameters, rest @ ..] = children else {
                    return;
                };
                self.open(FxHashSet::default());
                for &parameter in ast.child_ids(*parameters) {
                    let parts = ast.child_ids(parameter);
                    match (ast.node(parameter).kind, parts.split_first()) {
                        (AstNodeKind::Container, Some((&name, default))) => {
                            self.walk_all(default);
                            self.declare(name);
                        }
                        _ => self.walk(parameter),
                    }
                }
                self.scope().is_template = true;
                self.walk_all(rest);
                self.around.pop();
            }
            _ if is_linkage_spec(ast, id) => {
                for &child in children {
                    match ast.node(child).kind {
                        AstNodeKind::Block => self.walk_all(ast.child_ids(child)),
                        _ => self.walk(child),
                    }
                }
            }
            detail if is_declarator(detail) => self.declare(id),
            _ => self.walk_all(children),
        }
    }

    /// `using a::b;` or `using namespace a;`
    fn using(&mut self, id: AstNodeId) {
        let ast = self.ast;
        let Some(names) = ast.node_text(id).strip_prefix("using") else {
            return;
        };
        let names = names.trim().trim_end_matches(';');
        if is_namespace(names) {
            let names = self.full_names(names.trim_start_matches("namespace"));
            let names = names.into_iter().map(|name| name.text);
            self.scope().directives.extend(names);
            return;
        }
        for name in names.split(',') {
            let name = name.trim();
            let name = name.strip_prefix("typename ").unwrap_or(name);
            if let Some((_, short)) = name.rsplit_once("::") {
                let full = self.full_names(name);
                let known = self.scope().aliases.entry(short.trim()).or_default();
                add_overloads(known, full);
            }
        }
    }

    fn walk_namespace(&mut self, text: &str, children: &[AstNodeId]) {
        let ast = self.ast;
        let block = children
            .iter()
            .find(|&&child| ast.node(child).kind == AstNodeKind::Block);
        let name = children
            .first()
            .filter(|&&child| ast.node(child).kind == AstNodeKind::Identifier)
            .map(|&child| ast.node_text(child));
        let Some(&block) = block else {
            // `namespace fs = std::filesystem;`
            if let (Some(name), Some((_, target))) = (name, text.split_once('=')) {
                let target = self.full_names(target.trim_end_matches(';'));
                self.scope().aliases.insert(name, target);
            }
            return;
        };
        let mut at = self.around[self.around.len() - 1];
        // What an inline or unnamed namespace holds is also in the one around it.
        if let Some(name) = name.filter(|_| !text.starts_with("inline")) {
            for part in name.split("::").map(str::trim) {
                self.scopes[at].declared.insert(part);
                let path = match self.scopes[at].path.as_str() {
                    "" => part.to_string(),
                    outer => format!("{outer}.{part}"),
                };
                self.noted += path.len();
                if self.is_full() {
                    return;
                }
                at = match self.by_path.get(&path) {
                    Some(&known) => known,
                    None => {
                        self.by_path.insert(path.clone(), self.scopes.len());
                        self.scopes.push(Scope {
                            path,
                            ..Scope::default()
                        });
                        self.scopes.len() - 1
                    }
                };
            }
        }
        self.around.push(at);
        self.walk_all(ast.child_ids(block));
        self.around.pop();
    }

    fn walk_class(&mut self, children: &[AstNodeId]) {
        let ast = self.ast;
        let mut name = "";
        let mut declared = FxHashSet::default();
        for (at, &child) in children.iter().enumerate() {
            match ast.node(child).kind {
                AstNodeKind::Identifier if at == 0 => {
                    name = strip_template_args(ast.node_text(child));
                    self.scope().declared.insert(name);
                }
                AstNodeKind::Block => {
                    for &member in ast.child_ids(child) {
                        self.member_names(member, &mut declared);
                    }
                    self.noted += declared.len();
                    let members = Rc::new(std::mem::take(&mut declared));
                    self.members.insert(name, Rc::clone(&members));
                    self.open_class(members);
                    self.walk_all(ast.child_ids(child));
                    self.around.pop();
                }
                _ => {
                    self.inherited(child, &mut declared);
                    self.walk(child);
                }
            }
        }
    }

    /// The members of the classes named in a base clause.
    fn inherited(&self, bases: AstNodeId, out: &mut FxHashSet<&'a str>) {
        let ast = self.ast;
        let mut pending = vec![bases];
        while let Some(id) = pending.pop() {
            let mut parts = Vec::new();
            if self.path_parts(id, &mut parts) {
                let members = parts.last().and_then(|name| self.members.get(name));
                out.extend(members.into_iter().flat_map(|members| members.iter()));
            } else {
                pending.extend(ast.child_ids(id));
            }
        }
    }

    /// The names a class member declares; they are visible in the whole class.
    fn member_names(&self, id: AstNodeId, out: &mut FxHashSet<&'a str>) {
        let ast = self.ast;
        let children = ast.child_ids(id);
        match ast.node(id).kind {
            AstNodeKind::Container if is_template_decl(ast, id) => {
                if let Some(&inner) = children.last() {
                    self.member_names(inner, out);
                }
            }
            AstNodeKind::Container if ast.node_text(id).starts_with("enum") => {
                out.extend(self.enumerators(id));
            }
            AstNodeKind::Container | AstNodeKind::Declaration | AstNodeKind::FunctionDef => {
                for (at, &child) in children.iter().enumerate() {
                    if at > 0 && self.is_value(children[at - 1], child) {
                        continue;
                    }
                    if at > 0 || is_declarator(ast.node(child).detail) {
                        out.extend(self.declared_name(child));
                    }
                }
            }
            AstNodeKind::ClassDef => out.extend(children.first().map(|&name| ast.node_text(name))),
            _ => {}
        }
    }

    /// The name of an enumeration, and the names in it unless they need that name before them.
    fn enumerators(&self, id: AstNodeId) -> Vec<&'a str> {
        let ast = self.ast;
        let mut words = ast.node_text(id).split_whitespace().skip(1);
        let scoped = matches!(words.next(), Some("class" | "struct"));
        let mut names = Vec::new();
        for &child in ast.child_ids(id) {
            match ast.node(child).kind {
                AstNodeKind::Identifier => names.push(ast.node_text(child)),
                _ if scoped => {}
                _ => names.extend(ast.child_ids(child).iter().filter_map(|&value| {
                    let name = *ast.child_ids(value).first()?;
                    Some(ast.node_text(name))
                })),
            }
        }
        names
    }

    /// The name inside a declarator such as `*name[3]` or `name(int)`.
    fn declared_name(&self, id: AstNodeId) -> Option<&'a str> {
        let node = self.ast.node(id);
        match node.kind {
            AstNodeKind::Identifier => Some(strip_template_args(self.ast.node_text(id))),
            AstNodeKind::Assign => self.declared_name(*self.ast.child_ids(id).first()?),
            _ if is_declarator(node.detail) => self.declared_name(*self.ast.child_ids(id).first()?),
            _ => None,
        }
    }

    /// Whether `=` stands between two parts of a declaration.
    fn is_value(&self, before: AstNodeId, id: AstNodeId) -> bool {
        self.between(before, id).contains('=')
    }

    fn between(&self, before: AstNodeId, after: AstNodeId) -> &'a str {
        let ast = self.ast;
        let (start, end) = (ast.node(before).span.end, ast.node(after).span.start);
        ast.text.get(start as usize..end as usize).unwrap_or("")
    }

    /// A type and what is declared with it.
    fn declaration(&mut self, children: &[AstNodeId]) {
        let ast = self.ast;
        let mut parts = children
            .iter()
            .copied()
            .filter(|&child| ast.node(child).kind != AstNodeKind::Operator);
        let Some(mut before) = parts.next() else {
            return;
        };
        self.walk(before);
        for part in parts {
            if self.is_value(before, part) {
                self.walk(part);
            } else {
                self.declare(part);
            }
            before = part;
        }
    }

    /// Declares the name in a declarator, and reads the rest of it.
    fn declare(&mut self, id: AstNodeId) {
        let ast = self.ast;
        let node = ast.node(id);
        let children = ast.child_ids(id);
        match node.kind {
            AstNodeKind::Identifier => {
                self.scope()
                    .declared
                    .insert(strip_template_args(ast.node_text(id)));
            }
            AstNodeKind::Attribute => {}
            // `[a, b]`
            AstNodeKind::Opaque(_) => {
                for &name in children {
                    self.declare(name);
                }
            }
            _ if node.kind == AstNodeKind::Assign || is_declarator(node.detail) => {
                let Some((&inner, rest)) = children.split_first() else {
                    return;
                };
                let named = ast.node(inner).kind != AstNodeKind::Parameters;
                if named {
                    self.declare(inner);
                }
                let rest = if named { rest } else { children };
                if node.detail == AstNodeDetail::Container(ContainerKind::DeclFn) {
                    self.walk_block(rest);
                } else {
                    self.walk_all(rest);
                }
            }
            _ => self.walk(id),
        }
    }

    fn walk_function(&mut self, children: &[AstNodeId]) {
        let ast = self.ast;
        let mut opened = 0;
        for &child in children {
            let mut declarator = child;
            while is_declarator(ast.node(declarator).detail)
                && ast.node(declarator).detail != AstNodeDetail::Container(ContainerKind::DeclFn)
                && let Some(&inner) = ast.child_ids(declarator).first()
            {
                declarator = inner;
            }
            let node = ast.node(declarator);
            if opened == 0 && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn) {
                let mut parts = ast.child_ids(declarator);
                if let Some((&name, rest)) = parts.split_first()
                    && ast.node(name).kind != AstNodeKind::Parameters
                {
                    parts = rest;
                    if ast.node(name).kind == AstNodeKind::Attribute {
                        opened += self.open_path(name);
                    } else {
                        self.declare(name);
                    }
                }
                self.open(FxHashSet::default());
                opened += 1;
                self.walk_all(parts);
            } else if node.kind == AstNodeKind::Block {
                self.walk_all(ast.child_ids(child));
            } else if opened > 0 {
                // `: member(value), ...`
                for &initializer in ast.child_ids(child) {
                    self.walk_all(ast.child_ids(initializer).get(1..).unwrap_or_default());
                }
            } else {
                self.walk(child);
            }
        }
        self.around.truncate(self.around.len() - opened);
    }

    /// Opens the namespaces and the class that `a::B::f` names, as its body sees them.
    fn open_path(&mut self, name: AstNodeId) -> usize {
        let mut parts = Vec::new();
        if !self.path_parts(name, &mut parts) {
            return 0;
        }
        parts.pop();
        let mut path = String::new();
        let mut opened = 0;
        for part in parts {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(part);
            if let Some(&at) = self.by_path.get(&path) {
                self.around.push(at);
                opened += 1;
            } else if let Some(members) = self.members.get(part) {
                self.open_class(Rc::clone(members));
                opened += 1;
            }
        }
        opened
    }

    fn walk_loop(&mut self, id: AstNodeId, children: &[AstNodeId]) {
        self.open(FxHashSet::default());
        // `for (type name : range)`
        let colon = (self.ast.node(id).detail == AstNodeDetail::Loop(LoopKind::For))
            .then(|| {
                children
                    .windows(2)
                    .position(|pair| self.between(pair[0], pair[1]).trim() == ":")
            })
            .flatten();
        let rest = match colon {
            Some(at) => {
                self.walk(children[at + 1]);
                self.declaration(&children[..=at]);
                &children[at + 2..]
            }
            None => children,
        };
        self.walk_all(rest);
        self.around.pop();
    }

    fn use_name(&mut self, id: AstNodeId) {
        let name = strip_template_args(self.ast.node_text(id));
        if is_builtin_type_word(name) || matches!(name, "auto" | "void" | "this" | "nullptr") {
            return;
        }
        for found in self.lookup(name) {
            self.record(id, found);
        }
    }

    fn record(&mut self, id: AstNodeId, name: FullName) {
        self.noted += 1;
        let name = self.names.intern(&name);
        self.names.insert(id, name);
    }

    /// The parts of `a::b::c`; false when it is more than names or starts with `::`.
    fn path_parts(&self, id: AstNodeId, parts: &mut Vec<&'a str>) -> bool {
        let ast = self.ast;
        match (ast.node(id).kind, ast.child_ids(id)) {
            (AstNodeKind::Identifier, _) => {
                parts.push(strip_template_args(ast.node_text(id)));
                true
            }
            (AstNodeKind::Attribute, &[base, last]) => {
                self.path_parts(base, parts) && self.path_parts(last, parts)
            }
            _ => false,
        }
    }

    fn use_path(&mut self, id: AstNodeId) {
        let mut parts = Vec::new();
        if !self.path_parts(id, &mut parts) || parts.len() < 2 {
            return;
        }
        let mut names = self.lookup(parts[0]);
        if names.is_empty() {
            names.push(FullName::sure(parts[0]));
        }
        for part in &parts[1..] {
            names = self.members(&names, part);
        }
        let written = parts.join(".");
        if names.iter().any(|name| name.text != written) {
            for name in names {
                self.record(id, name);
            }
        }
    }
}

/// `callee` as it is written, without template arguments and spaces around `::`.
pub(crate) fn written_name(ast: &NormalizedAst, callee: AstNodeId) -> String {
    let written = strip_template_args(ast.node_text(callee));
    let parts: Vec<&str> = written.split("::").map(str::trim).collect();
    parts.join("::")
}

/// Whether `name` can be the one of a library function: these are global or in `std`.
pub(crate) fn is_library_name(name: &str) -> bool {
    !without_std_prefix(name).contains("::")
}

/// The name to look up what a library function does. After `namespace s = std;`, `s::f` is
/// `::std::f`. Any other name is what is written.
pub(crate) fn library_name(ast: &NormalizedAst, callee: AstNodeId) -> String {
    let written = written_name(ast, callee);
    let meant = ast.names.of(callee).filter(|meant| meant.certain);
    let meant = meant.map(|meant| format!("::{}", ast.names.text(meant.name).replace('.', "::")));
    let mut names = std::iter::once(written.clone()).chain(meant);
    let library = names.find(|name| is_library_name(name));
    library.unwrap_or(written)
}

fn is_declarator(detail: AstNodeDetail) -> bool {
    matches!(
        detail,
        AstNodeDetail::Container(
            ContainerKind::DeclFn
                | ContainerKind::DeclPointer
                | ContainerKind::DeclArray
                | ContainerKind::DeclParen
        )
    )
}
