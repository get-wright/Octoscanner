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
use crate::cpp_cfg::{is_linkage_spec, is_template_decl, strip_template_args};
use crate::cpp_index::is_builtin_type_word;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, FullName, ImportedNames,
    ImportedNamesBuilder, LoopKind, NormalizedAst,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// `None` if the time for the file ran out.
pub(crate) fn resolve(ast: &NormalizedAst, limits: &ParseLimits<'_>) -> Option<ImportedNames> {
    let mut resolver = Resolver {
        ast,
        spaces: vec![Scope::default()],
        by_path: FxHashMap::default(),
        members: FxHashMap::default(),
        scopes: Vec::new(),
        names: ImportedNamesBuilder::default(),
    };
    let names_others = ast.nodes.iter().any(|node| {
        let text = ast.slice(node.span);
        match node.kind {
            AstNodeKind::Import => text.starts_with("using"),
            AstNodeKind::Container => is_namespace(text),
            _ => false,
        }
    });
    if names_others {
        resolver.by_path.insert(String::new(), 0);
        resolver.scopes.push(Place::Space(0));
        for &id in ast.child_ids(ast.root) {
            if limits.interrupted() {
                return None;
            }
            resolver.walk(id);
        }
    }
    Some(resolver.names.finish())
}

fn is_namespace(text: &str) -> bool {
    let text = text.strip_prefix("inline").map_or(text, str::trim_start);
    text.strip_prefix("namespace")
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

#[derive(Default)]
struct Scope<'a> {
    /// The namespace, with dots; empty for the global one.
    path: String,
    declared: FxHashSet<&'a str>,
    /// Names that stand for another: by `using a::b` and `namespace x = a::b`.
    aliases: FxHashMap<&'a str, String>,
    /// The namespaces of `using namespace`.
    directives: Vec<String>,
}

enum Place<'a> {
    /// A namespace, which can be opened again.
    Space(usize),
    /// A class, a function or a block.
    Local(Scope<'a>),
}

struct Resolver<'a> {
    ast: &'a NormalizedAst,
    spaces: Vec<Scope<'a>>,
    by_path: FxHashMap<String, usize>,
    /// The members of each class, for functions defined outside it.
    members: FxHashMap<&'a str, FxHashSet<&'a str>>,
    /// Innermost last.
    scopes: Vec<Place<'a>>,
    names: ImportedNamesBuilder,
}

/// What a name was found to be.
enum Found {
    /// Something of this file with no other name, or nothing known.
    Itself,
    Named(String),
    /// Perhaps one of these.
    Guess(Vec<String>),
}

impl<'a> Resolver<'a> {
    fn scope(&mut self) -> &mut Scope<'a> {
        match self.scopes.last_mut() {
            Some(Place::Local(scope)) => scope,
            Some(Place::Space(at)) => &mut self.spaces[*at],
            None => &mut self.spaces[0],
        }
    }

    /// The scopes around the current node, innermost first.
    fn around(&self) -> impl Iterator<Item = &Scope<'a>> {
        self.scopes.iter().rev().map(|place| match place {
            Place::Local(scope) => scope,
            Place::Space(at) => &self.spaces[*at],
        })
    }

    fn lookup(&self, name: &str) -> Found {
        for scope in self.around() {
            if let Some(target) = scope.aliases.get(name) {
                return Found::Named(target.clone());
            }
            if scope.declared.contains(name) {
                return match scope.path.as_str() {
                    "" => Found::Itself,
                    path => Found::Named(format!("{path}.{name}")),
                };
            }
        }
        let mut guesses: Vec<String> = Vec::new();
        for directive in self.around().flat_map(|scope| &scope.directives) {
            if let Some(target) = self.member(directive, name) {
                return Found::Named(target);
            }
            // `std` in `std::string` is `std` itself.
            if directive.split('.').next() == Some(name) {
                return Found::Itself;
            }
            guesses.push(format!("{directive}.{name}"));
        }
        if guesses.is_empty() {
            Found::Itself
        } else {
            Found::Guess(guesses)
        }
    }

    /// What `name` is in a namespace, as far as the file shows.
    fn member(&self, path: &str, name: &str) -> Option<String> {
        let space = &self.spaces[*self.by_path.get(path)?];
        match space.aliases.get(name) {
            Some(target) => Some(target.clone()),
            None => space
                .declared
                .contains(name)
                .then(|| format!("{path}.{name}")),
        }
    }

    /// The full name of `a::b::c`, written in a `using` or a namespace alias.
    fn full_name(&self, text: &str) -> String {
        let text = text.trim();
        let parts: Vec<&str> = text
            .split("::")
            .map(strip_template_args)
            .filter(|part| !part.is_empty())
            .collect();
        let Some((&first, rest)) = parts.split_first() else {
            return String::new();
        };
        let mut name = match self.lookup(first) {
            Found::Named(name) if !text.starts_with("::") => name,
            // `using boost::x` after `using namespace std` is what it says.
            _ => first.to_string(),
        };
        for part in rest {
            name.push('.');
            name.push_str(part);
        }
        name
    }

    fn walk_all(&mut self, ids: &[AstNodeId]) {
        for &id in ids {
            self.walk(id);
        }
    }

    fn walk_block(&mut self, ids: &[AstNodeId]) {
        self.scopes.push(Place::Local(Scope::default()));
        self.walk_all(ids);
        self.scopes.pop();
    }

    fn walk(&mut self, id: AstNodeId) {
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
                        self.spaces[0].declared.insert(ast.node_text(name));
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
                self.scopes.push(Place::Local(Scope::default()));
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
                self.scopes.pop();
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
                self.walk_all(rest);
            }
            AstNodeDetail::Container(ContainerKind::Other) if is_linkage_spec(ast, id) => {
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
            let name = self.full_name(names.trim_start_matches("namespace"));
            self.scope().directives.push(name);
            return;
        }
        for name in names.split(',') {
            let name = name.trim();
            let name = name.strip_prefix("typename ").unwrap_or(name);
            if let Some((_, short)) = name.rsplit_once("::") {
                let full = self.full_name(name);
                self.scope().aliases.insert(short.trim(), full);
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
                let target = self.full_name(target.trim_end_matches(';'));
                self.scope().aliases.insert(name, target);
            }
            return;
        };
        let mut at = match self.scopes.last() {
            Some(&Place::Space(at)) => at,
            _ => 0,
        };
        // What an inline or unnamed namespace holds is also in the one around it.
        if let Some(name) = name.filter(|_| !text.starts_with("inline")) {
            for part in name.split("::").map(str::trim) {
                self.spaces[at].declared.insert(part);
                let path = match self.spaces[at].path.as_str() {
                    "" => part.to_string(),
                    outer => format!("{outer}.{part}"),
                };
                at = match self.by_path.get(&path) {
                    Some(&known) => known,
                    None => {
                        self.by_path.insert(path.clone(), self.spaces.len());
                        self.spaces.push(Scope {
                            path,
                            ..Scope::default()
                        });
                        self.spaces.len() - 1
                    }
                };
            }
        }
        self.scopes.push(Place::Space(at));
        self.walk_all(ast.child_ids(block));
        self.scopes.pop();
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
                    self.members.insert(name, declared.clone());
                    self.scopes.push(Place::Local(Scope {
                        declared: std::mem::take(&mut declared),
                        ..Scope::default()
                    }));
                    self.walk_all(ast.child_ids(child));
                    self.scopes.pop();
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
                out.extend(members.into_iter().flatten());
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
                self.scopes.push(Place::Local(Scope::default()));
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
        self.scopes.truncate(self.scopes.len() - opened);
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
                self.scopes.push(Place::Space(at));
                opened += 1;
            } else if let Some(members) = self.members.get(part) {
                let declared = members.clone();
                self.scopes.push(Place::Local(Scope {
                    declared,
                    ..Scope::default()
                }));
                opened += 1;
            }
        }
        opened
    }

    fn walk_loop(&mut self, id: AstNodeId, children: &[AstNodeId]) {
        self.scopes.push(Place::Local(Scope::default()));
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
        self.scopes.pop();
    }

    fn use_name(&mut self, id: AstNodeId) {
        let name = strip_template_args(self.ast.node_text(id));
        if is_builtin_type_word(name) || matches!(name, "auto" | "void" | "this" | "nullptr") {
            return;
        }
        match self.lookup(name) {
            Found::Itself => {}
            Found::Named(text) => self.record(id, FullName::sure(text)),
            Found::Guess(names) => {
                for text in names {
                    let or_own = true;
                    let guess = FullName::guess(text);
                    self.record(id, FullName { or_own, ..guess });
                }
            }
        }
    }

    fn record(&mut self, id: AstNodeId, name: FullName) {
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
        let (bases, certain) = match self.lookup(parts[0]) {
            Found::Itself => (vec![parts[0].to_string()], true),
            Found::Named(name) => (vec![name], true),
            Found::Guess(names) => (names, false),
        };
        for base in bases {
            // The namespace may only pass the name on.
            let mut text = self
                .member(&base, parts[1])
                .unwrap_or_else(|| format!("{base}.{}", parts[1]));
            for part in &parts[2..] {
                text.push('.');
                text.push_str(part);
            }
            if text != parts.join(".") {
                let name = FullName {
                    text,
                    certain,
                    or_own: !certain,
                };
                self.record(id, name);
            }
        }
    }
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
