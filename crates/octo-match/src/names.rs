//! Matching a dotted name in a rule against a name the code imported, and what a metavariable
//! binds there.
//!
//! After `from subprocess import run`, the one identifier `run` is `subprocess.run` as well as
//! `run`. A rule's `$X.run(...)` then binds `$X` to `subprocess`, which is written nowhere at
//! the call: such a binding points at the identifier and names the part of it that is meant.

use crate::compiler::{CompiledFormula, CompiledRule};
use crate::semantics::{is_ellipsis_literal, is_template_name, template_base, template_matches};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, FullName, HoleKind, LanguageId,
    NameChanges, NameId, NameUse, NormalizedAst, ParsedPattern, PatternHoleKind, RuleId,
    string_literal_parts,
};
use rustc_hash::{FxHashMap, FxHashSet};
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
    let found = ast.names.of(id).chain(ast.names.in_import(id));
    let mut names: Vec<NameId> = found.map(|found| found.name).collect();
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

/// What the rules of a set ask about names, to tell which of them a change in what the names of
/// a file mean can matter to.
#[derive(Clone, Debug, Default)]
pub(crate) struct RuleNames {
    /// The dotted names written in rules, by language and first part; no first part when the
    /// name starts with a hole.
    names: FxHashMap<(LanguageId, Option<Box<str>>), RulesByName>,
    /// Metavariables that a rule uses twice, by which it compares names of the file with each
    /// other.
    compare: Vec<(LanguageId, RuleId, HoleUse)>,
}

/// The parts after the first; `None` for a hole.
type RuleName = Vec<Option<Box<str>>>;
type RulesByName = FxHashMap<RuleName, NameRules>;

/// The rules that write one dotted name.
#[derive(Clone, Debug, Default)]
struct NameRules {
    rules: Vec<RuleId>,
    /// Those that report what a hole in the name stands for.
    focused: Vec<RuleId>,
}

impl RuleNames {
    pub(crate) fn add(&mut self, rule: RuleId, compiled: &CompiledRule) {
        let formulas: Vec<&CompiledFormula> = match compiled {
            CompiledRule::Search { formula } => vec![formula],
            CompiledRule::Taint {
                sources,
                sanitizers,
                sinks,
            } => [sources, sanitizers, sinks]
                .into_iter()
                .flatten()
                .map(|clause| &clause.formula)
                .collect(),
        };
        for formula in formulas {
            let uses = self.add_formula(rule, formula, &mut Vec::new()).into_iter();
            let twice = uses.filter(|(_, uses)| uses.count > 1);
            self.compare
                .extend(twice.map(|((language, _), uses)| (language, rule, uses)));
        }
    }

    /// Returns how often a match may use each metavariable. `focus` are those that are reported.
    fn add_formula<'a>(
        &mut self,
        rule: RuleId,
        formula: &'a CompiledFormula,
        focus: &mut Vec<&'a str>,
    ) -> HoleUses {
        let mut uses = HoleUses::default();
        let mut add = |more: HoleUses| {
            for (hole, more) in more {
                let uses = uses.entry(hole).or_default();
                uses.count += more.count;
                uses.places.extend(more.places);
            }
        };
        match formula {
            CompiledFormula::Pattern { patterns } => {
                patterns
                    .iter()
                    .for_each(|p| add(self.add_pattern(rule, p, focus)));
            }
            CompiledFormula::Either { alternatives } => {
                for alternative in alternatives {
                    for (hole, more) in self.add_formula(rule, alternative, focus) {
                        let most = uses.entry(hole).or_default();
                        most.count = more.count.max(most.count);
                        most.places.extend(more.places);
                    }
                }
            }
            CompiledFormula::Conjunction {
                positives,
                insides,
                nots,
                focus_metavariable,
            } => {
                let outer = focus.len();
                focus.extend(focus_metavariable.as_deref());
                positives
                    .iter()
                    .for_each(|f| add(self.add_formula(rule, f, focus)));
                let patterns = insides.iter().chain(nots).flatten();
                patterns.for_each(|p| add(self.add_pattern(rule, p, focus)));
                focus.truncate(outer);
            }
        }
        uses
    }

    fn add_pattern(&mut self, rule: RuleId, pattern: &ParsedPattern, focus: &[&str]) -> HoleUses {
        let mut uses = HoleUses::default();
        let ast = &pattern.ast;
        let hole = |id: AstNodeId| {
            let AstNodeKind::Hole { index, .. } = ast.node(id).kind else {
                return None;
            };
            match &pattern.holes.get(index as usize)?.kind {
                PatternHoleKind::Metavariable { name } => Some((ast.language, name.clone())),
                _ => None,
            }
        };
        for at in 0..ast.nodes.len() {
            let id = AstNodeId(at as u32);
            if let Some(hole) = hole(id) {
                let uses = uses.entry(hole).or_default();
                uses.count += 1;
                uses.places.push(HolePlace::of(ast, id));
            }
            let parts = name_parts(ast, id);
            let first = ast.node(parts[0]).kind;
            if matches!(first, AstNodeKind::Identifier | AstNodeKind::Hole { .. })
                || is_ellipsis_literal(ast, parts[0])
            {
                let mut holes = parts.iter().filter_map(|&part| hole(part));
                let focused = holes.any(|(_, name)| focus.contains(&name.as_str()));
                let mut parts = parts.into_iter().map(|part| name_part(ast, part));
                let first = parts.next().flatten();
                let names = self.names.entry((ast.language, first)).or_default();
                let rules = names.entry(parts.collect()).or_default();
                if rules.rules.last() != Some(&rule) {
                    rules.rules.push(rule);
                }
                if focused && rules.focused.last() != Some(&rule) {
                    rules.focused.push(rule);
                }
            }
        }
        uses
    }

    /// The rules that may give other results when the names of a file change like this.
    pub(crate) fn that_tell(&self, language: LanguageId, changes: &NameChanges) -> Vec<RuleId> {
        let mut found = BTreeSet::new();
        if self.compare.iter().any(|(of, ..)| *of == language) {
            self.that_compare(language, changes, &mut found);
        }
        for change in &changes.names {
            let [alone, in_project] = [&change.alone, &change.in_project].map(|names| {
                let split = |name: &FullName| -> Split {
                    let kind = (name.certain, name.or_own);
                    (name.text.split('.').map(Into::into).collect(), kind)
                };
                names.iter().map(split).collect::<Vec<_>>()
            });
            let firsts: BTreeSet<Option<&Box<str>>> = alone
                .iter()
                .chain(&in_project)
                .map(|(name, _)| Some(&name[0]))
                .chain([None])
                .collect();
            for first in firsts {
                let Some(names) = self.names.get(&(language, first.cloned())) else {
                    continue;
                };
                for (wanted, NameRules { rules, focused }) in names {
                    if rules.iter().all(|rule| found.contains(rule)) {
                        continue;
                    }
                    let parts_of = |(name, (certain, _)): &Split| match first {
                        Some(first) if *first == name[0] => {
                            matched_parts(wanted, &name[1..], *certain)
                        }
                        None if *certain => (1..name.len())
                            .fold(0, |all, at| all | matched_parts(wanted, &name[at..], true)),
                        _ => 0,
                    };
                    // Those that may be the file's own are told from those that are sure.
                    let matched = |names: &[Split]| {
                        names.iter().fold([0, 0], |mut all, name| {
                            all[usize::from(name.1.1)] |= parts_of(name);
                            all
                        })
                    };
                    if matched(&alone) != matched(&in_project) {
                        found.extend(rules);
                    } else if !focused.is_empty() {
                        // Another name that matches as well gives another place to report.
                        let matching = |names: &'_ [Split]| -> BTreeSet<Split> {
                            let matching = names.iter().filter(|name| parts_of(name) != 0);
                            matching.cloned().collect()
                        };
                        if matching(&alone) != matching(&in_project) {
                            found.extend(focused);
                        }
                    }
                }
            }
        }
        found.into_iter().collect()
    }
}

/// Whether two names of a file that were the same no longer are, or the reverse. The names are
/// compared with some of their last parts taken off, and the result is how many that takes at
/// least: 0 for whole names, 1 for what they are read from.
fn regrouped(changes: &NameChanges) -> Option<usize> {
    let changed = changes.names.iter().map(|change| (change, 0));
    let others = changes
        .others
        .iter()
        .map(|(name, attributes)| (name, *attributes));
    let mut names: Vec<(usize, Vec<&str>, Vec<&str>)> = Vec::new();
    for (change, attributes) in changed.chain(others) {
        let mut before = sorted(change.alone.iter().map(|name| name.text.as_str()));
        let mut after = sorted(change.in_project.iter().map(|name| name.text.as_str()));
        let last_parts = |names: &[&'_ str]| -> BTreeSet<String> {
            let parts = names.iter().filter_map(|name| name.rsplit('.').next());
            parts.map(str::to_string).collect()
        };
        // What `from . import f` reads from has no name of its own before.
        let unnamed = before
            .iter()
            .all(|name| name.is_empty() || name.ends_with('.'));
        if !unnamed && last_parts(&before) != last_parts(&after) {
            return Some(0);
        }
        // A rule that asks for more parts than one side has tells the two apart by itself.
        let mut taken_off: usize = 0;
        while !before.is_empty() && !after.is_empty() {
            let base = |name: &&'_ str| name.rfind('.');
            let further = [&before, &after]
                .map(|names| sorted(names.iter().filter_map(|name| Some(&name[..base(name)?]))));
            names.push((taken_off.saturating_sub(attributes), before, after));
            [before, after] = further;
            taken_off += 1;
        }
    }
    let deepest = names.iter().map(|&(taken_off, ..)| taken_off).max()?;
    (0..=deepest).find(|&most| {
        let near = || names.iter().filter(|(taken_off, ..)| *taken_off <= most);
        let before = groups(near().map(|(_, before, _)| before));
        before.is_none() || before != groups(near().map(|(.., after)| after))
    })
}

fn sorted<'a>(names: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut names: Vec<&str> = names.collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// Which of the sets have a name in common, each given by the first set it is like. `None` if
/// two sets are like a third and not like each other.
fn groups<'a>(sets: impl Iterator<Item = &'a Vec<&'a str>>) -> Option<Vec<usize>> {
    fn first(like: &[usize], mut at: usize) -> usize {
        while like[at] != at {
            at = like[at];
        }
        at
    }
    let mut like: Vec<usize> = Vec::new();
    let mut found: FxHashMap<&str, (usize, usize)> = FxHashMap::default();
    for (at, names) in sets.enumerate() {
        like.push(at);
        for name in names {
            let (other, count) = found.entry(name).or_insert((at, 0));
            *count += 1;
            let (a, b) = (first(&like, *other), first(&like, at));
            like[a.max(b)] = a.min(b);
        }
    }
    let like: Vec<usize> = (0..like.len()).map(|at| first(&like, at)).collect();
    let mut sizes = vec![0; like.len()];
    like.iter().for_each(|&at| sizes[at] += 1);
    let mut shared = vec![0; like.len()];
    for (at, count) in found.into_values() {
        shared[like[at]] = count.max(shared[like[at]]);
    }
    (sizes == shared).then_some(like)
}

impl RuleNames {
    /// Adds the rules that may find two names of the file the same before the changes and not
    /// after, or the reverse.
    fn that_compare(
        &self,
        language: LanguageId,
        changes: &NameChanges,
        found: &mut BTreeSet<RuleId>,
    ) {
        let compare = self.compare.iter().filter(|(of, ..)| *of == language);
        if language != LanguageId::Python {
            return found.extend(compare.map(|&(_, rule, _)| rule));
        }
        let regrouped = regrouped(changes).unwrap_or(usize::MAX);
        let all = changes
            .names
            .iter()
            .chain(changes.others.iter().map(|(name, _)| name));
        let names = all.flat_map(|change| change.alone.iter().chain(&change.in_project));
        let words = names.flat_map(|name| name.text.split('.'));
        let attributes = changes.attributes.iter().map(|attribute| &**attribute);
        let words: FxHashSet<&str> = words.chain(attributes).collect();
        for (_, rule, uses) in compare {
            // Two places have to hold something with an imported name for this to matter.
            let mut possible = uses.places.iter().filter(|place| {
                let next = place.next.as_deref();
                next.is_none_or(|next| words.contains(next))
            });
            let deepest = uses.places.iter().map(|place| place.taken_off).max();
            if deepest >= Some(regrouped) && possible.nth(1).is_some() {
                found.insert(*rule);
            }
        }
    }
}

/// The uses of each metavariable of a language.
type HoleUses = FxHashMap<(LanguageId, String), HoleUse>;

#[derive(Clone, Debug, Default)]
struct HoleUse {
    /// How often one match uses it, at most.
    count: usize,
    places: Vec<HolePlace>,
}

#[derive(Clone, Debug)]
struct HolePlace {
    /// How many parts follow it in a dotted name.
    taken_off: usize,
    /// The first of them, if the rule writes it out.
    next: Option<Box<str>>,
}

impl HolePlace {
    fn of(pattern: &NormalizedAst, hole: AstNodeId) -> Self {
        let mut name = hole;
        while let Some(outer) = pattern.node(name).parent
            && qualified(pattern, outer).is_some()
        {
            name = outer;
        }
        let parts = name_parts(pattern, name);
        let at = parts.iter().position(|&part| part == hole).unwrap_or(0);
        let next = parts.get(at + 1).and_then(|&next| name_part(pattern, next));
        let taken_off = match parts.len() - 1 - at {
            // A part in the middle is compared by its text, which any change may give another.
            after if at > 0 && after > 0 => usize::MAX,
            after => after,
        };
        Self { taken_off, next }
    }
}

/// [`FullName::certain`] and [`FullName::or_own`].
type FullNameKind = (bool, bool);
type Split = (Vec<Box<str>>, FullNameKind);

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
