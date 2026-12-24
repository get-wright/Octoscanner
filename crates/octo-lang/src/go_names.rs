//! What a package name in Go code means, for packages the file renames or imports with a dot.
//!
//! A package imported in the plain way is always written by its own name, as rules write it.
//! `import h "net/http"` makes `h` mean `http`, except where a variable `h` hides it, and after
//! `import . "os"` a capitalized name that is not declared here is from `os`.
//!
//! A package goes by the name in its `package` clause. For one outside the project that is not
//! known, and the last part of the import path is taken without a version: `yaml` for
//! `gopkg.in/yaml.v3`.
//!
//! An import is written here as its path and `:`, and a name from a dot import as `path*Name`.

use crate::go_index::{GoImportAlias, extract_imports, strip_major_version_suffix};
use crate::names::{KnownNames, name_hash};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ClauseKind, ContainerKind, FullName, ImportedNames,
    NormalizedAst,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeSet;

/// What a Go file imports under another name, and what it adds to its package.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GoImports {
    pub(crate) uses: BTreeSet<Box<str>>,
    pub(crate) package: Box<str>,
    /// Hashes of the capitalized names declared at the top level. Sorted.
    pub(crate) declared: Vec<u64>,
}

/// The name an import stands for as far as its path tells.
pub(crate) fn go_name(import: &str) -> Option<FullName> {
    let at = import.find([':', '*'])?;
    let package = package_name(&import[..at])?;
    let name = &import[at + 1..];
    Some(FullName {
        text: match name {
            "" => package.to_string(),
            _ => format!("{package}.{name}"),
        },
        certain: name.is_empty(),
    })
}

fn package_name(path: &str) -> Option<&str> {
    let path = strip_major_version_suffix(path).unwrap_or(path);
    let last = path.rsplit('/').next()?;
    let last = match last.rsplit_once(".v") {
        Some((name, version)) if version.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => last,
    };
    // `go-yaml` and `yaml-go` are by convention called `yaml`.
    let plain = ["go-", "golang-", "go."]
        .iter()
        .find_map(|prefix| last.strip_prefix(prefix))
        .or_else(|| {
            ["-go", ".go"]
                .iter()
                .find_map(|suffix| last.strip_suffix(suffix))
        })
        .unwrap_or(last);
    let is_name = |c: char| c.is_alphanumeric() || c == '_';
    (!plain.is_empty() && plain.chars().all(is_name)).then_some(plain)
}

pub(crate) fn resolve(ast: &NormalizedAst, known: &KnownNames) -> (ImportedNames, GoImports) {
    let mut resolver = Resolver {
        ast,
        known,
        renamed: FxHashMap::default(),
        dots: Vec::new(),
        declared: FxHashSet::default(),
        local: Vec::new(),
        names: ImportedNames::default(),
        uses: BTreeSet::new(),
    };
    let mut package = "";
    let mut imports = Vec::new();
    let top = ast.child_ids(ast.root);
    for &id in top {
        match ast.node(id).kind {
            AstNodeKind::Import => extract_imports(ast, id, &mut imports),
            AstNodeKind::FunctionDef => {
                // A method starts with its receiver.
                if let Some(&name) = ast.child_ids(id).first() {
                    resolver.declare_top(name);
                }
            }
            AstNodeKind::Declaration if ast.node_text(id).starts_with("package") => {
                package = ast.child_ids(id).first().map_or("", |&n| ast.node_text(n));
            }
            AstNodeKind::Declaration => {
                for &spec in ast.child_ids(id) {
                    for name in resolver.declared_names(spec) {
                        resolver.declare_top(name);
                    }
                }
            }
            _ => {}
        }
    }
    for import in imports {
        match import.alias {
            GoImportAlias::Named(name) => {
                resolver.renamed.insert(name, format!("{}:", import.path));
            }
            GoImportAlias::Dot => resolver.dots.push(import.path),
            GoImportAlias::Default | GoImportAlias::Blank => {}
        }
    }
    if !resolver.renamed.is_empty() || !resolver.dots.is_empty() {
        for &id in top {
            resolver.walk(id);
        }
    }
    resolver.names.finish();
    let mut declared: Vec<u64> = resolver
        .declared
        .iter()
        .map(|name| name_hash(name))
        .collect();
    declared.sort_unstable();
    let facts = GoImports {
        uses: resolver.uses,
        package: package.into(),
        declared,
    };
    (resolver.names, facts)
}

struct Resolver<'a> {
    ast: &'a NormalizedAst,
    known: &'a KnownNames,
    /// The import behind each name that is not the package's own.
    renamed: FxHashMap<String, String>,
    /// The paths of dot imports.
    dots: Vec<String>,
    declared: FxHashSet<&'a str>,
    /// Names declared in the blocks around the current node, innermost last.
    local: Vec<&'a str>,
    names: ImportedNames,
    uses: BTreeSet<Box<str>>,
}

fn is_exported(name: &str) -> bool {
    name.starts_with(char::is_uppercase)
}

impl<'a> Resolver<'a> {
    fn declare_top(&mut self, id: AstNodeId) {
        let name = self.ast.node_text(id);
        if self.ast.node(id).kind == AstNodeKind::Identifier && is_exported(name) {
            self.declared.insert(name);
        }
    }

    fn declare(&mut self, id: AstNodeId) {
        let name = self.ast.node_text(id);
        if self.ast.node(id).kind == AstNodeKind::Identifier
            && (self.renamed.contains_key(name) || (!self.dots.is_empty() && is_exported(name)))
        {
            self.local.push(name);
        }
    }

    fn walk_all(&mut self, ids: &[AstNodeId]) {
        for &id in ids {
            self.walk(id);
        }
    }

    /// The names one `var`, `const` or `type` specification declares.
    fn declared_names(&self, spec: AstNodeId) -> Vec<AstNodeId> {
        let children = self.ast.child_ids(spec);
        let Some((&first, _)) = children.split_first() else {
            return Vec::new();
        };
        match self.ast.node(spec).kind {
            // `a, b = 1, 2`
            AstNodeKind::Assign => match self.ast.node(first).kind {
                AstNodeKind::Identifier => vec![first],
                _ => self.ast.child_ids(first).to_vec(),
            },
            // `a, b T`
            AstNodeKind::Declaration => children[..children.len() - 1].to_vec(),
            // `T struct { ... }`
            _ => vec![first],
        }
    }

    fn walk(&mut self, id: AstNodeId) {
        let ast = self.ast;
        let node = ast.node(id);
        let children = ast.child_ids(id);
        match node.kind {
            AstNodeKind::Import | AstNodeKind::ControlJump | AstNodeKind::Literal => {}
            AstNodeKind::Identifier => self.use_name(id),
            AstNodeKind::Attribute => {
                if let Some(&base) = children.first() {
                    self.use_qualifier(base);
                }
            }
            AstNodeKind::FunctionDef | AstNodeKind::Lambda => self.walk_function(children),
            AstNodeKind::Block
            | AstNodeKind::If
            | AstNodeKind::Loop
            | AstNodeKind::Switch
            | AstNodeKind::Case => self.walk_block(children),
            AstNodeKind::Opaque(_) => {
                // `case v := <-c`, in a block of its own.
                if let [targets, value] = *children
                    && ast.text
                        [ast.node(targets).span.end as usize..ast.node(value).span.start as usize]
                        .contains(":=")
                {
                    self.walk(value);
                    self.declare_all(targets);
                } else if ast.node_text(id).starts_with("case") {
                    self.walk_block(children);
                } else {
                    self.walk_all(children);
                }
            }
            AstNodeKind::Assign if ast.op_text(id) == ":=" => {
                self.walk_all(children.get(1..).unwrap_or_default());
                if let Some(&targets) = children.first() {
                    self.declare_all(targets);
                }
            }
            AstNodeKind::Declaration if !ast.node_text(id).starts_with("package") => {
                for &spec in children {
                    let names = self.declared_names(spec);
                    let is_type = ast.node(spec).kind == AstNodeKind::Container;
                    if is_type {
                        self.declare_all(names[0]);
                    }
                    for &child in ast.child_ids(spec) {
                        if !names.contains(&child) && ast.node(child).kind != AstNodeKind::Literal {
                            self.walk(child);
                        }
                    }
                    if !is_type {
                        for name in names {
                            self.declare(name);
                        }
                    }
                }
            }
            AstNodeKind::LabeledStmt => self.walk_all(children.get(1..).unwrap_or_default()),
            AstNodeKind::Container => self.walk_container(id, children),
            _ => self.walk_all(children),
        }
    }

    fn walk_container(&mut self, id: AstNodeId, children: &[AstNodeId]) {
        let ast = self.ast;
        let is_name = |id: AstNodeId| ast.node(id).kind == AstNodeKind::Identifier;
        match ast.node(id).detail {
            AstNodeDetail::Clause(ClauseKind::Range) => {
                if let [targets, value] = *children {
                    self.walk(value);
                    if ast.op_text(id) == ":=" {
                        self.declare_all(targets);
                    } else {
                        self.walk(targets);
                    }
                } else {
                    self.walk_all(children);
                }
            }
            // `Name: value`, where the name is that of a field.
            AstNodeDetail::Container(ContainerKind::Pair) => {
                let field = children
                    .first()
                    .is_some_and(|&key| matches!(ast.child_ids(key), [name] if is_name(*name)));
                self.walk_all(&children[usize::from(field)..]);
            }
            AstNodeDetail::Container(ContainerKind::Other) => {
                if is_qualified_type(ast, id) {
                    return self.use_qualifier(children[0]);
                }
                // Fields of a struct, methods of an interface and type parameters: names, then
                // a type. A lone name is an embedded type.
                let text = ast.node_text(id);
                let named = text.starts_with(|c: char| c.is_alphabetic() || c == '_')
                    && !["map", "chan", "struct", "interface", "func"]
                        .iter()
                        .any(|word| {
                            text.strip_prefix(word).is_some_and(|rest| {
                                !rest.starts_with(|c: char| c.is_alphanumeric())
                            })
                        });
                let kinds = |&&id: &&AstNodeId| ast.node(id).kind != AstNodeKind::Literal;
                let parts = children.iter().filter(kinds).count();
                let names = children.iter().take_while(|&&child| is_name(child)).count();
                let skip = if named {
                    names.min(parts.saturating_sub(1))
                } else {
                    0
                };
                self.walk_all(&children[skip..]);
            }
            _ => self.walk_all(children),
        }
    }

    fn walk_block(&mut self, children: &[AstNodeId]) {
        let outer = self.local.len();
        self.walk_all(children);
        self.local.truncate(outer);
    }

    fn walk_function(&mut self, children: &[AstNodeId]) {
        let ast = self.ast;
        let outer = self.local.len();
        let mut names = Vec::new();
        let Some((&body, signature)) = children.split_last() else {
            return;
        };
        for &part in signature {
            match ast.node(part).kind {
                AstNodeKind::Parameters => {
                    // Types are not read among the names: `func (t *t) f(h h.T)`.
                    for &parameter in ast.child_ids(part) {
                        let parts = ast.child_ids(parameter);
                        let (typ, own) = match parts.split_last() {
                            Some((&typ, own)) => (typ, own),
                            None => (parameter, parts),
                        };
                        names.extend_from_slice(own);
                        self.walk(typ);
                    }
                }
                AstNodeKind::Identifier => {}
                _ => {
                    // Type parameters, or a result type.
                    if ast.node_text(part).starts_with('[')
                        && !ast.node_text(part).starts_with("[]")
                    {
                        for &parameter in ast.child_ids(part) {
                            if let Some((_, own)) = ast.child_ids(parameter).split_last() {
                                for &name in own {
                                    self.declare(name);
                                }
                            }
                        }
                    }
                    self.walk(part);
                }
            }
        }
        for name in names {
            self.declare(name);
        }
        self.walk(body);
        self.local.truncate(outer);
    }

    fn declare_all(&mut self, targets: AstNodeId) {
        self.declare(targets);
        for &target in self.ast.child_ids(targets) {
            self.declare(target);
        }
    }

    /// The base of `base.Name`.
    fn use_qualifier(&mut self, base: AstNodeId) {
        let name = self.ast.node_text(base);
        if self.ast.node(base).kind == AstNodeKind::Identifier
            && let Some(import) = self.renamed.get(name).cloned()
        {
            if !self.local.contains(&name) {
                self.record(base, &import);
            }
        } else {
            self.walk(base);
        }
    }

    /// A name that stands alone.
    fn use_name(&mut self, id: AstNodeId) {
        let name = self.ast.node_text(id);
        if is_exported(name) && !self.declared.contains(name) && !self.local.contains(&name) {
            for at in 0..self.dots.len() {
                let import = format!("{}*{name}", self.dots[at]);
                self.record(id, &import);
            }
        }
    }

    fn record(&mut self, id: AstNodeId, import: &str) {
        if !self.uses.contains(import) {
            self.uses.insert(import.into());
        }
        match self.known.get(import) {
            Some(names) => {
                for name in names {
                    self.names.insert(id, name);
                }
            }
            None => {
                if let Some(name) = go_name(import) {
                    self.names.insert(id, &name);
                }
            }
        }
    }
}

/// `http.Client` where a type is expected.
fn is_qualified_type(ast: &NormalizedAst, id: AstNodeId) -> bool {
    matches!(ast.child_ids(id), &[base, last]
        if [base, last].iter().all(|&part| ast.node(part).kind == AstNodeKind::Identifier)
            && ast.text[ast.node(base).span.end as usize..].starts_with('.'))
}
