//! Matching a dotted name in a rule against a name the code imported, and what a metavariable
//! binds there.
//!
//! After `from subprocess import run`, the one identifier `run` is `subprocess.run` as well as
//! `run`. A rule's `$X.run(...)` then binds `$X` to `subprocess`, which is written nowhere at
//! the call: such a binding points at the identifier and names the part of it that is meant.

use crate::compiler::{CompiledFormula, CompiledRule};
use crate::semantics::{
    is_ellipsis_literal, is_fstring_text, is_template_name, template_base, template_matches,
};
use crate::text_regex::TextRegex;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, HoleKind, LanguageId, NameId, NameUse,
    NormalizedAst, ParsedPattern, RuleId, string_literal_parts,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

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

/// Whether two parts of the code are the same. The smaller answer of several counts where all are
/// needed.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Same {
    No,
    /// They hold names that may stand for the same import, or for something else.
    Perhaps,
    Yes,
}

impl From<bool> for Same {
    fn from(same: bool) -> Self {
        if same { Self::Yes } else { Self::No }
    }
}

/// What a match takes for granted: that these two parts of the code are the same or, if it is one
/// part, that a name there is the import it may be. That is the last part, if it is known.
pub(crate) type Doubt = (AstNodeId, AstNodeId, Option<NameId>);

/// What is taken for granted where two parts of the code that may be the same count as that: each
/// is the import it may be.
pub(crate) fn doubts_between(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId) -> Vec<Doubt> {
    let meant = [a, b].map(|id| (id, meant_names(ast, id)));
    let one_import = meant.iter().all(|(_, meant)| meant.origins().count() == 1);
    let unsure = meant
        .iter()
        .filter(|(_, meant)| one_import && !meant.surely);
    let doubts: Vec<Doubt> = unsure.map(|&(id, _)| (id, id, None)).collect();
    if doubts.is_empty() {
        // Which of its imports a name is depends on the other one.
        return vec![(a, b, None)];
    }
    doubts
}

/// Whether a match with these `doubts` also takes `doubt` for granted, there or at another use of
/// the same names.
pub(crate) fn is_doubted(ast: &NormalizedAst, doubts: &[Doubt], doubt: Doubt) -> bool {
    let same = |a: AstNodeId, b: AstNodeId| {
        a == b || (ast.node_text(a) == ast.node_text(b) && ast.names.of(a).eq(ast.names.of(b)))
    };
    let (a, b, import) = doubt;
    doubts.iter().any(|&(c, d, other)| {
        let fits = import.is_none() || other.is_none() || import == other;
        fits && ((same(a, c) && same(b, d)) || (same(a, d) && same(b, c)))
    })
}

/// What is inside the quotes of a string literal, or a text of an f-string.
fn content(ast: &NormalizedAst, literal: AstNodeId) -> Option<String> {
    if is_fstring_text(ast, literal) {
        return Some(ast.node_text(literal).to_string());
    }
    let parts = string_literal_parts(ast.language, ast.node_text(literal))?;
    Some(parts.iter().map(|part| part.body.as_ref()).collect())
}

/// Whether the text of what a metavariable stands for matches: as it is written, or the import that
/// it names.
pub(crate) fn text_matches(ast: &NormalizedAst, binding: Binding, regex: &TextRegex) -> bool {
    let names = &ast.names;
    match binding.what {
        Bound::Content => content(ast, binding.node).is_some_and(|text| regex.matches(&text)),
        Bound::Name(name) => regex.matches(&names.text(name)),
        Bound::LastPart(name) => regex.matches(names.last_part(name)),
        Bound::Node => {
            let is_import = |found: &NameUse| {
                found.certain
                    && !found.or_own
                    && !found.passed_on
                    && names.parent(found.name).is_none()
            };
            let mut imports = names.of(binding.node).filter(is_import);
            regex.matches(ast.node_text(binding.node))
                || imports.any(|import| regex.matches(names.last_part(import.name)))
        }
    }
}

/// Compares two bindings of one metavariable; `None` when both are whole nodes, whose structure
/// decides. Rules that use one name for a string's content and for code are rejected.
pub(crate) fn bindings_equal(ast: &NormalizedAst, a: Binding, b: Binding) -> Option<Same> {
    match (a.what, b.what) {
        _ if a == b => Some(Same::Yes),
        (Bound::Node, Bound::Node) => None,
        (Bound::Content, _) | (_, Bound::Content) => {
            Some((content(ast, a.node) == content(ast, b.node)).into())
        }
        _ => {
            let written = |binding: Binding| match binding.what {
                Bound::Name(name) => Some(ast.names.text(name)),
                Bound::LastPart(name) => Some(ast.names.last_part(name).to_string()),
                _ => written_name(ast, binding.node),
            };
            let meant = |binding: Binding| match binding.what {
                Bound::Name(name) => Meant::surely(Some(name)),
                Bound::LastPart(_) => Meant::surely(None),
                _ => meant_names(ast, binding.node),
            };
            // In Python every imported name is recorded, and what is only written like one is
            // something else.
            let is_name = |binding: Binding| matches!(binding.what, Bound::Name(_));
            let by_text = ast.language != LanguageId::Python || !(is_name(a) || is_name(b));
            let as_written = by_text && written(a).is_some_and(|a| written(b) == Some(a));
            Some(meant(a).same(&meant(b)).max(as_written.into()))
        }
    }
}

/// Whether two names in the code are imported from the same place.
pub(crate) fn same_import(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId) -> Same {
    if ast.names.is_empty() {
        return Same::No;
    }
    let others = meant_names(ast, b);
    if others.names.is_empty() {
        return Same::No;
    }
    meant_names(ast, a).same(&others)
}

/// The imported names that something in the code may stand for.
struct Meant {
    /// Whether each is only passed on by what has this name.
    names: BTreeMap<NameId, bool>,
    /// It stands for nothing else, such as a variable of the file.
    surely: bool,
}

impl Meant {
    fn surely(name: Option<NameId>) -> Self {
        let (names, surely) = (name.map(|name| (name, false)).into_iter().collect(), true);
        Self { names, surely }
    }

    /// Where it comes from, whichever way it came.
    fn origins(&self) -> impl Iterator<Item = NameId> + '_ {
        let origins = self.names.iter().filter(|(_, passed_on)| !**passed_on);
        origins.map(|(&name, _)| name)
    }

    fn same(&self, other: &Self) -> Same {
        if !self.names.keys().any(|name| other.names.contains_key(name)) {
            Same::No
        } else if self.surely
            && other.surely
            && self.origins().count() == 1
            && self.origins().eq(other.origins())
        {
            Same::Yes
        } else {
            // One may also be another import, as after `try` and `except ImportError`.
            Same::Perhaps
        }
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
fn meant_names(ast: &NormalizedAst, id: AstNodeId) -> Meant {
    let found = ast.names.of(id);
    let mut surely = found.clone().all(|name| name.certain && !name.or_own);
    let mut names: BTreeMap<_, _> = found.map(|name| (name.name, name.passed_on)).collect();
    let is_import = |id: AstNodeId| ast.node(id).kind == AstNodeKind::Import;
    if is_import(id) || ast.node(id).parent.is_some_and(is_import) {
        let written = ast.names.find(ast.node_text(id));
        names.extend(written.map(|name| (name, false)));
    }
    if let Some((base, last)) = qualified(ast, id) {
        let base = meant_names(ast, base);
        surely &= base.surely;
        for (base, passed_on) in base.names {
            if let Some(name) = ast.names.child(Some(base), ast.node_text(last)) {
                names.entry(name).or_insert(passed_on);
            }
        }
        // Nothing is recorded for a C++ name that is where it says.
        if ast.language == LanguageId::Cpp
            && names.is_empty()
            && let Some(written) = written_name(ast, id).and_then(|name| ast.names.find(&name))
        {
            names.insert(written, false);
        }
    }
    Meant { names, surely }
}

/// The parts of a dotted name `a.b.c`; the node itself if it is not one.
fn name_parts(ast: &NormalizedAst, id: AstNodeId) -> Vec<AstNodeId> {
    match qualified(ast, id) {
        Some((base, last)) => {
            let mut parts = name_parts(ast, base);
            parts.push(last);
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
                CompiledFormula::Pattern { patterns, .. } => self.add_patterns(rule, patterns),
                CompiledFormula::Either { alternatives } => formulas.extend(alternatives),
                CompiledFormula::Conjunction {
                    positives,
                    insides,
                    nots,
                    not_insides,
                    ..
                } => {
                    formulas.extend(positives);
                    let patterns = insides.iter().chain(nots).chain(not_insides).flatten();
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
            // `a.b.c` holds the name `a.b` as well.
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
                let mut parts = rest.iter().zip(wanted);
                if rest.len() == wanted.len()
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
    /// Set if the name may also be the project's own.
    pub(crate) doubt: Option<Doubt>,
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
        (
            meant_names(source, base).names,
            written_name(source, base),
            last,
        )
    });
    let adds = |name: NameId| {
        let names = &source.names;
        match &written {
            Some((bases, base, last)) => !names.parent(name).is_some_and(|parent| {
                *last == names.last_part(name)
                    && (bases.contains_key(&parent) || *base == Some(names.text(parent)))
            }),
            None => parts.len() > 1 || names.last_part(name) != source.node_text(src_id),
        }
    };
    let found = source.names.of(src_id).filter(|found| adds(found.name));
    found
        .filter_map(|found| {
            let holes = fill(pattern, &parts, source, src_id, found, holes)?;
            // What is passed on is one of the other names, but not which.
            let import = (!found.passed_on).then_some(found.name);
            let doubt = found.or_own.then_some((src_id, src_id, import));
            Some(ImportedMatch { holes, doubt })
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
