//! Matching a dotted name in a rule against a name the code imported, and what a metavariable
//! binds there.
//!
//! After `from subprocess import run`, the one identifier `run` is `subprocess.run` as well as
//! `run`. A rule's `$X.run(...)` then binds `$X` to `subprocess`, which is written nowhere at
//! the call: such a binding points at the identifier and names the part of it that is meant.

use crate::semantics::{is_ellipsis_literal, is_template_name, template_base, template_matches};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, FullName, HoleKind, LanguageId, NameId,
    NameUse, NormalizedAst, string_literal_parts,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// What a metavariable stands for.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct Binding {
    /// The node it was found at, which a focus reports.
    pub(crate) node: AstNodeId,
    what: Bound,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
enum Bound {
    Node,
    /// The text inside a string literal.
    Content,
    /// The module or object an imported name comes from.
    Name(NameId),
    /// The last part of an imported name.
    LastPart(NameId),
}

impl Binding {
    pub(crate) fn node(node: AstNodeId) -> Self {
        let what = Bound::Node;
        Self { node, what }
    }

    pub(crate) fn content(node: AstNodeId) -> Self {
        let what = Bound::Content;
        Self { node, what }
    }
}

/// Compares two bindings of one metavariable; `None` when both are whole nodes, whose structure
/// decides. Rules that use one name for a string's content and for code are rejected.
pub(crate) fn bindings_equal(ast: &NormalizedAst, a: Binding, b: Binding) -> Option<bool> {
    let content = |binding: Binding| {
        string_literal_parts(ast.language, ast.node_text(binding.node))
            .map(|parts| parts.iter().map(|p| p.body.as_ref()).collect::<String>())
    };
    match (a.what, b.what) {
        _ if a == b => Some(true),
        (Bound::Node, Bound::Node) => None,
        (Bound::Content, _) | (_, Bound::Content) => Some(content(a) == content(b)),
        _ => {
            let written = |binding: Binding| match binding.what {
                Bound::Name(name) => Some(full_name(ast, name)),
                Bound::LastPart(name) => Some(ast.names.last_part(name).to_string()),
                _ => written_name(ast, binding.node),
            };
            let meant = |binding: Binding| match binding.what {
                Bound::Name(name) => vec![name],
                Bound::LastPart(_) => Vec::new(),
                _ => meant_names(ast, binding.node),
            };
            let others = meant(b);
            Some(
                meant(a).iter().any(|name| others.contains(name))
                    || written(a).is_some_and(|a| written(b) == Some(a)),
            )
        }
    }
}

/// Whether two names in the code are imported from the same place.
pub(crate) fn same_import(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId) -> bool {
    if ast.names.is_empty() {
        return false;
    }
    let others = meant_names(ast, b);
    !others.is_empty() && meant_names(ast, a).iter().any(|name| others.contains(name))
}

fn full_name(ast: &NormalizedAst, name: NameId) -> String {
    let last = ast.names.last_part(name);
    match ast.names.parent(name) {
        Some(parent) => format!("{}.{last}", full_name(ast, parent)),
        None => last.to_string(),
    }
}

/// `a.b.c` as it is written, for a node that is only a dotted name.
fn written_name(ast: &NormalizedAst, id: AstNodeId) -> Option<String> {
    let parts: Vec<&str> = name_parts(ast, id)
        .into_iter()
        .map(|part| (ast.node(part).kind == AstNodeKind::Identifier).then(|| ast.node_text(part)))
        .collect::<Option<_>>()?;
    Some(parts.join("."))
}

/// The imported names a node stands for, including attributes read from one.
fn meant_names(ast: &NormalizedAst, id: AstNodeId) -> Vec<NameId> {
    let mut names: Vec<NameId> = ast.names.of(id).map(|found| found.name).collect();
    if let Some((base, last)) = qualified(ast, id) {
        for parent in meant_names(ast, base) {
            names.extend(ast.names.child(Some(parent), ast.node_text(last)));
        }
    }
    names
}

/// The parts of a dotted name `a.b.c`; the node itself if it is not one.
fn name_parts(ast: &NormalizedAst, id: AstNodeId) -> Vec<AstNodeId> {
    match qualified(ast, id) {
        Some((base, last)) => {
            // `a::b::c` holds `b::c`, `a.b.c` holds `a.b`.
            let mut parts = name_parts(ast, base);
            parts.extend(name_parts(ast, last));
            parts
        }
        None => vec![id],
    }
}

/// The two halves of a name `base.last` that may be a module's, as opposed to `pointer->field`.
fn qualified(ast: &NormalizedAst, id: AstNodeId) -> Option<(AstNodeId, AstNodeId)> {
    let node = ast.node(id);
    let &[base, last] = ast.child_ids(id) else {
        return None;
    };
    let joins = match (ast.language, node.kind) {
        (LanguageId::Python | LanguageId::Go, AstNodeKind::Attribute) => true,
        (LanguageId::Cpp, AstNodeKind::Attribute) => ast.op_text(id) == "::",
        // A Go type `http.Client`.
        (LanguageId::Go, AstNodeKind::Container) => {
            node.detail == AstNodeDetail::Container(ContainerKind::Other)
                && ast.node(base).kind != AstNodeKind::Container
                && ast.node(last).kind != AstNodeKind::Container
                && ast.text[ast.node(base).span.end as usize..].starts_with('.')
        }
        _ => false,
    };
    joins.then_some((base, last))
}

/// The dotted names written in the rules, to tell whether a name's meaning matters to any.
#[derive(Clone, Debug, Default)]
pub(crate) struct RuleNames {
    /// By language and first part; no first part when the name starts with a hole.
    names: FxHashMap<(LanguageId, Option<Box<str>>), FxHashSet<RuleName>>,
}

/// The parts after the first; `None` for a hole.
type RuleName = Vec<Option<Box<str>>>;

impl RuleNames {
    pub(crate) fn add(&mut self, pattern: &NormalizedAst) {
        for at in 0..pattern.nodes.len() {
            let parts = name_parts(pattern, AstNodeId(at as u32));
            let first = pattern.node(parts[0]).kind;
            if matches!(first, AstNodeKind::Identifier | AstNodeKind::Hole { .. })
                || is_ellipsis_literal(pattern, parts[0])
            {
                let mut parts = parts.into_iter().map(|part| name_part(pattern, part));
                let first = parts.next().flatten();
                let names = self.names.entry((pattern.language, first)).or_default();
                names.insert(parts.collect());
            }
        }
    }

    /// Whether some rule can tell that a name means `new` and not `old`.
    pub(crate) fn tell_apart(
        &self,
        language: LanguageId,
        old: &FullName,
        new: &[FullName],
    ) -> bool {
        let parts =
            |name: &FullName| -> Vec<Box<str>> { name.text.split('.').map(Into::into).collect() };
        let old = (parts(old), old.certain);
        let new: Vec<_> = new.iter().map(|name| (parts(name), name.certain)).collect();
        let firsts = new
            .iter()
            .chain([&old])
            .map(|(name, _)| Some(name[0].clone()));
        firsts.chain([None]).any(|first| {
            let Some(rules) = self.names.get(&(language, first.clone())) else {
                return false;
            };
            rules.iter().any(|rule| {
                let matched = |(name, certain): &(Vec<Box<str>>, bool)| match &first {
                    Some(first) if *first == name[0] => matched_parts(rule, &name[1..], *certain),
                    None if *certain => (1..name.len())
                        .fold(0, |all, at| all | matched_parts(rule, &name[at..], true)),
                    _ => 0,
                };
                matched(&old) != new.iter().fold(0, |all, name| all | matched(name))
            })
        })
    }
}

/// How many parts of `rule` a name takes up, as a bit; none when they differ.
fn matched_parts(rule: &RuleName, name: &[Box<str>], certain: bool) -> u64 {
    let mut parts = name.iter().zip(rule);
    let same = name.len() <= rule.len()
        && parts.all(|(part, wanted)| wanted.as_ref().map_or(certain, |wanted| wanted == part));
    if same { 1 << name.len().min(63) } else { 0 }
}

fn name_part(pattern: &NormalizedAst, id: AstNodeId) -> Option<Box<str>> {
    (pattern.node(id).kind == AstNodeKind::Identifier).then(|| pattern.node_text(id).into())
}

/// The ways a dotted name in a rule matches what `src_id` was imported as, each with the holes
/// it fills. What is written at `src_id` is compared elsewhere.
pub(crate) fn imported_matches(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
    holes: &[String],
) -> Vec<Vec<(u32, Binding)>> {
    if !source.names.has(src_id) {
        return Vec::new();
    }
    let parts = name_parts(pattern, pat_id);
    if parts.len() == 1 && pattern.node(pat_id).kind != AstNodeKind::Identifier {
        return Vec::new();
    }
    let found = source.names.of(src_id);
    found
        // `import http` leaves nothing to add to what is written.
        .filter(|found| {
            parts.len() > 1 || source.names.last_part(found.name) != source.node_text(src_id)
        })
        .filter_map(|found| fill(pattern, &parts, source, src_id, found, holes))
        .collect()
}

fn fill(
    pattern: &NormalizedAst,
    parts: &[AstNodeId],
    source: &NormalizedAst,
    src_id: AstNodeId,
    found: NameUse,
    holes: &[String],
) -> Option<Vec<(u32, Binding)>> {
    let names = &source.names;
    let mut filled = Vec::new();
    // A hole takes any name, so it says nothing about a name that is only a guess.
    let mut bind = |id: AstNodeId, what: Bound| match pattern.node(id).kind {
        _ if !found.certain => false,
        AstNodeKind::Hole {
            kind: HoleKind::Metavariable,
            index,
        } => {
            filled.push((index, Binding { node: src_id, what }));
            true
        }
        AstNodeKind::Hole { .. } => true,
        _ => is_ellipsis_literal(pattern, id),
    };
    let (&first, rest) = parts.split_first()?;
    let mut name = found.name;
    for (at, &part) in rest.iter().enumerate().rev() {
        let wanted = pattern.node_text(part);
        let same = if pattern.node(part).kind != AstNodeKind::Identifier {
            bind(part, Bound::LastPart(name))
        } else if at + 1 == rest.len() && is_template_name(pattern, wanted) {
            // The arguments are written at the use, the name perhaps differently.
            template_base(wanted) == names.last_part(name)
                && template_matches(wanted, source.node_text(src_id), holes)
        } else {
            wanted == names.last_part(name)
        };
        if !same {
            return None;
        }
        name = names.parent(name)?;
    }
    let same = if pattern.node(first).kind == AstNodeKind::Identifier {
        names.parent(name).is_none() && pattern.node_text(first) == names.last_part(name)
    } else {
        bind(first, Bound::Name(name))
    };
    same.then_some(filled)
}
