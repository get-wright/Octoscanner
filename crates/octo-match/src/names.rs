//! Matching a dotted name in a rule against a name the code imported, and what a metavariable
//! binds there.
//!
//! After `from subprocess import run`, the one identifier `run` is `subprocess.run` as well as
//! `run`. A rule's `$X.run(...)` then binds `$X` to `subprocess`, which is written nowhere at
//! the call: such a binding points at the identifier and names the part of it that is meant.

use crate::compiler::{CompiledFormula, CompiledRule};
use crate::semantics::{is_ellipsis_literal, is_template_name, template_base, template_matches};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, HoleKind, LanguageId, NameId, NameUse,
    NormalizedAst, ParsedPattern, RuleId, string_literal_parts,
};
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;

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
            // In Python every imported name is recorded, and what is only written like one is
            // something else.
            let is_name = |binding: Binding| matches!(binding.what, Bound::Name(_));
            let by_text = ast.language != LanguageId::Python || !(is_name(a) || is_name(b));
            Some(
                meant(a).iter().any(|name| others.contains(name))
                    || (by_text && written(a).is_some_and(|a| written(b) == Some(a))),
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

/// The imported names a node stands for, including attributes read from one, or the module it
/// names in an import statement.
fn meant_names(ast: &NormalizedAst, id: AstNodeId) -> Vec<NameId> {
    let mut names: Vec<NameId> = ast.names.of(id).map(|found| found.name).collect();
    let is_import = |id: AstNodeId| ast.node(id).kind == AstNodeKind::Import;
    if is_import(id) || ast.node(id).parent.is_some_and(is_import) {
        names.extend(ast.names.find(ast.node_text(id)));
    }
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

/// The dotted names that rules write, to tell which rules can find something else when names in
/// a file change.
#[derive(Clone, Debug, Default)]
pub(crate) struct RuleNames(FxHashMap<(LanguageId, RulePart), RulesByName>);

/// A part of a dotted name in a rule; `None` for a hole. The first is in the key of the map.
type RulePart = Option<Box<str>>;
/// The other parts, and a rule that writes them.
type RulesByName = BTreeSet<(Vec<RulePart>, RuleId)>;

impl RuleNames {
    pub(crate) fn add(&mut self, rule: RuleId, compiled: &CompiledRule) {
        let mut formulas: Vec<&CompiledFormula> = match compiled {
            CompiledRule::Search { formula } => vec![formula],
            CompiledRule::Taint {
                sources,
                sanitizers,
                sinks,
            } => {
                let clauses = sources.iter().chain(sanitizers).chain(sinks);
                clauses.map(|clause| &clause.formula).collect()
            }
        };
        while let Some(formula) = formulas.pop() {
            match formula {
                CompiledFormula::Pattern { patterns } => self.add_patterns(rule, patterns),
                CompiledFormula::Either { alternatives } => formulas.extend(alternatives),
                CompiledFormula::Conjunction {
                    positives,
                    insides,
                    nots,
                    ..
                } => {
                    formulas.extend(positives);
                    let patterns = insides.iter().chain(nots).flatten();
                    self.add_patterns(rule, patterns);
                }
            }
        }
    }

    fn add_patterns<'a>(
        &mut self,
        rule: RuleId,
        patterns: impl IntoIterator<Item = &'a ParsedPattern>,
    ) {
        for ParsedPattern { ast, .. } in patterns {
            for at in 0..ast.nodes.len() {
                let mut parts = name_parts(ast, AstNodeId(at as u32))
                    .into_iter()
                    .map(|part| {
                        let is_written = ast.node(part).kind == AstNodeKind::Identifier;
                        is_written.then(|| ast.node_text(part).into())
                    });
                let first = parts.next().flatten();
                let names = self.0.entry((ast.language, first)).or_default();
                names.insert((parts.collect(), rule));
            }
        }
    }

    /// The rules with a dotted name that matches one of `changed`, which are the names that
    /// something in a file no longer has, or has now.
    pub(crate) fn that_tell(&self, language: LanguageId, changed: &BTreeSet<&str>) -> Vec<RuleId> {
        let mut rules = BTreeSet::new();
        let mut add = |first: RulePart, rest: &[&str]| {
            for (wanted, rule) in self.0.get(&(language, first)).into_iter().flatten() {
                // What the rule has more is written in the code.
                let mut parts = rest.iter().zip(wanted);
                if rest.len() <= wanted.len()
                    && parts.all(|(part, wanted)| wanted.as_ref().is_none_or(|w| **w == **part))
                {
                    rules.insert(*rule);
                }
            }
        };
        for name in changed {
            let name: Vec<&str> = name.split('.').collect();
            add(Some(name[0].into()), &name[1..]);
            // A hole in front takes any number of parts.
            (1..name.len()).for_each(|at| add(None, &name[at..]));
        }
        rules.into_iter().collect()
    }
}

/// One way a dotted name in a rule matches what an identifier was imported as.
pub(crate) struct ImportedMatch {
    /// The holes it fills.
    pub(crate) holes: Vec<(u32, Binding)>,
    /// See [`FullName::or_own`].
    pub(crate) or_own: bool,
}

/// The ways a dotted name in a rule matches what `src_id` was imported as. What is written at
/// `src_id` is compared elsewhere.
pub(crate) fn imported_matches(
    pattern: &NormalizedAst,
    pat_id: AstNodeId,
    source: &NormalizedAst,
    src_id: AstNodeId,
    holes: &[String],
) -> Vec<ImportedMatch> {
    if !source.names.has(src_id) {
        return Vec::new();
    }
    let parts = name_parts(pattern, pat_id);
    if parts.len() == 1 && pattern.node(pat_id).kind != AstNodeKind::Identifier {
        return Vec::new();
    }
    // `import http` leaves nothing to add to what is written, and neither does `m.f` that is `f`
    // of what `m` is.
    let written = qualified(source, src_id).map(|(base, last)| {
        let last = source.node_text(last);
        (meant_names(source, base), written_name(source, base), last)
    });
    let adds = |name: NameId| {
        let names = &source.names;
        match &written {
            Some((bases, base, last)) => !names.parent(name).is_some_and(|parent| {
                *last == names.last_part(name)
                    && (bases.contains(&parent) || *base == Some(full_name(source, parent)))
            }),
            None => parts.len() > 1 || names.last_part(name) != source.node_text(src_id),
        }
    };
    let found = source.names.of(src_id).filter(|found| adds(found.name));
    found
        .filter_map(|found| {
            let holes = fill(pattern, &parts, source, src_id, found, holes)?;
            let or_own = found.or_own;
            Some(ImportedMatch { holes, or_own })
        })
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
