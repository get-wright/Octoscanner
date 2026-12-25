//! What a package name in Go code means, for packages the file renames.
//!
//! A package imported in the plain way is always written by its own name, as rules write it.
//! `import h "net/http"` makes `h` mean `http`, except where a variable `h` hides it.
//!
//! A package goes by the name in its `package` clause. For one outside the project that is not
//! known, and the last part of the import path is taken without a version: `yaml` for
//! `gopkg.in/yaml.v3`.
//!
//! Not followed: `import . "os"`, after which `Exit` is `os.Exit`.

use crate::ParseLimits;
use crate::go_index::{GoImportAlias, extract_imports, strip_major_version_suffix};
use crate::names::{Import, ImportFacts, ImportTargets, Meaning, Meanings, ResolvedNames};
use octo_core::{AstNodeId, AstNodeKind, ByteSpan, FullName, ImportedNamesBuilder, NormalizedAst};
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;
use std::ops::Range;

/// What a Go file imports under another name, and the package it belongs to.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GoImports {
    pub(crate) uses: BTreeSet<Import>,
    pub(crate) package: Box<str>,
}

/// The name an import stands for as far as its path tells.
pub(crate) fn name_alone(import: &Import) -> Option<FullName> {
    package_name(&import.module).map(FullName::sure)
}

/// The name of the package at an import path by convention, if the path has one.
pub(crate) fn package_name(path: &str) -> Option<&str> {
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

/// `None` if the time for the file ran out.
pub(crate) fn resolve(
    ast: &NormalizedAst,
    targets: &ImportTargets,
    limits: &ParseLimits<'_>,
) -> Option<ResolvedNames> {
    let mut facts = GoImports::default();
    let mut imports = Vec::new();
    for &id in ast.child_ids(ast.root) {
        match ast.node(id).kind {
            AstNodeKind::Import => extract_imports(ast, id, &mut imports),
            AstNodeKind::Declaration if ast.node_text(id).starts_with("package") => {
                let name = ast.child_ids(id).first();
                facts.package = name.map_or("", |&name| ast.node_text(name)).into();
            }
            _ => {}
        }
    }
    let renamed = imports.into_iter().filter_map(|import| match import.alias {
        GoImportAlias::Named(name) => Some((name, Import::module(import.path.into()))),
        _ => None,
    });
    let renamed: FxHashMap<String, Import> = renamed.collect();
    let mut names = ImportedNamesBuilder::default();
    if !renamed.is_empty() {
        let is_renamed = |id: AstNodeId| renamed.contains_key(ast.node_text(id));
        // Where each name is a variable, a type or a parameter instead.
        let mut hidden: FxHashMap<&str, Vec<Range<u32>>> = FxHashMap::default();
        let mut uses = Vec::new();
        for at in 0..ast.nodes.len() {
            if at.is_multiple_of(1024) && limits.interrupted() {
                return None;
            }
            let id = AstNodeId(at as u32);
            for (name, place) in declared(ast, id) {
                if is_renamed(name) {
                    hidden.entry(ast.node_text(name)).or_default().push(place);
                }
            }
            if ast.node(id).kind == AstNodeKind::Attribute || is_qualified_type(ast, id) {
                uses.extend(ast.child_ids(id).first().filter(|&&base| is_renamed(base)));
            }
        }
        for id in uses {
            let (name, start) = (ast.node_text(id), ast.node(id).span.start);
            let places = hidden.get(name).into_iter().flatten();
            if places.into_iter().any(|place| place.contains(&start)) {
                continue;
            }
            let import = &renamed[name];
            for name in Meaning::of(import.clone()).names(targets, name_alone) {
                let name = names.intern(&name);
                names.insert(id, name);
            }
            facts.uses.insert(import.clone());
        }
    }
    Some(ResolvedNames {
        names: names.finish(),
        facts: Some(ImportFacts::Go(facts)),
        meanings: Meanings::default(),
        exceeded: false,
    })
}

/// The names that a statement or parameter list declares, each with the part of the text in which
/// it means that.
fn declared(ast: &NormalizedAst, id: AstNodeId) -> Vec<(AstNodeId, Range<u32>)> {
    let (node, children) = (ast.node(id), ast.child_ids(id));
    let end = || {
        let is_block = |&id: &AstNodeId| match ast.node(id).kind {
            AstNodeKind::FunctionDef
            | AstNodeKind::Lambda
            | AstNodeKind::Block
            | AstNodeKind::If
            | AstNodeKind::Loop
            | AstNodeKind::Switch
            | AstNodeKind::Case => true,
            AstNodeKind::Opaque(_) => ast.node_text(id).starts_with("case"),
            _ => false,
        };
        let mut around = std::iter::successors(node.parent, |&id| ast.node(id).parent);
        let block = around.find(is_block).unwrap_or(ast.root);
        ast.node(block).span.end
    };
    let from = |start: u32, names: &[AstNodeId]| {
        let end = end();
        names.iter().map(|&name| (name, start..end)).collect()
    };
    // `a` in `a := 1`, `a, b` in `a, b := 1, 2`
    let targets = |id: AstNodeId| match ast.node(id).kind {
        AstNodeKind::Identifier => vec![id],
        _ => ast.child_ids(id).to_vec(),
    };
    let is_declaration = |id: AstNodeId| ast.node(id).kind == AstNodeKind::Declaration;
    match node.kind {
        AstNodeKind::Assign if ast.op_text(id) == ":=" => match children.first() {
            Some(&first) => from(node.span.end, &targets(first)),
            None => Vec::new(),
        },
        // `case v := <-c`, and `range`
        AstNodeKind::Opaque(_) | AstNodeKind::Container => match *children {
            [first, value]
                if ast.text
                    [ast.node(first).span.end as usize..ast.node(value).span.start as usize]
                    .contains(":=") =>
            {
                from(node.span.end, &targets(first))
            }
            _ => Vec::new(),
        },
        AstNodeKind::Declaration if !node.parent.is_some_and(is_declaration) => {
            let specs = children.iter().flat_map(|&spec| {
                let (ByteSpan { start, end }, parts) = (ast.node(spec).span, ast.child_ids(spec));
                match (ast.node(spec).kind, parts) {
                    (_, []) => Vec::new(),
                    // `a, b = 1, 2`
                    (AstNodeKind::Assign, &[first, ..]) => from(end, &targets(first)),
                    // `a, b T`
                    (AstNodeKind::Declaration, [names @ .., _]) => from(end, names),
                    // `T struct { ... }`, which may name itself.
                    (_, [name, ..]) => from(start, &[*name]),
                }
            });
            specs.collect()
        }
        AstNodeKind::FunctionDef | AstNodeKind::Lambda => {
            let Some((&body, signature)) = children.split_last() else {
                return Vec::new();
            };
            let mut found = Vec::new();
            for &part in signature {
                let text = ast.node_text(part);
                // The types among the parameters do not see them: `func (t *t) f(h h.T)`. Type
                // parameters are seen at once.
                let start = match ast.node(part).kind {
                    AstNodeKind::Parameters => ast.node(body).span.start,
                    _ if text.starts_with('[') && !text.starts_with("[]") => {
                        ast.node(part).span.start
                    }
                    _ => continue,
                };
                for &parameter in ast.child_ids(part) {
                    if let [names @ .., _] = ast.child_ids(parameter) {
                        found.extend(names.iter().map(|&name| (name, start..node.span.end)));
                    }
                }
            }
            found
        }
        _ => Vec::new(),
    }
}

/// `http.Client` where a type is expected.
fn is_qualified_type(ast: &NormalizedAst, id: AstNodeId) -> bool {
    matches!(ast.child_ids(id), &[base, last]
        if ast.node(id).kind == AstNodeKind::Container
            && [base, last].iter().all(|&part| ast.node(part).kind == AstNodeKind::Identifier)
            && ast.text[ast.node(base).span.end as usize..].starts_with('.'))
}
