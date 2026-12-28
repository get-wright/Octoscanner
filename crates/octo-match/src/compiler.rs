use crate::compiled_plan::CompiledPlan;
use crate::semantics::{
    Refused, content_wildcard, find_regex_string, hole_names, is_new_expression,
    lift_string_metavariables, tokens,
};
use crate::text_regex::TextRegex;
use crate::yaml_util::{SourceIndex, as_bool, as_str, yaml_to_json};
use octo_core::{
    AstNode, AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ContainerKind, DirectCallPatternSpec,
    ExactnessDefaults, HoleKind, IndirectArgConstraint, LanguageId, ParsedPattern, PatternHoleKind,
    PatternLanguageHost, RuleConfigError, RuleConfigErrorCode, RuleId, RuleMode, Severity,
    TaintClauseKind,
};
use rustc_hash::{FxHashMap, FxHashSet};
use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use saphyr_parser::Span;
use std::collections::BTreeSet;

/// Input YAML rule source passed to [`compile_rules`].
#[derive(Copy, Clone, Debug)]
pub struct RuleSource<'a> {
    pub file: &'a str,
    pub content: &'a str,
}

/// Read-only metadata describing a compiled taint clause and its normalized exactness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledTaintClauseMeta {
    pub kind: TaintClauseKind,
    pub exact: bool,
}

/// Read-only metadata for a compiled rule.
#[derive(Clone, Debug)]
pub struct CompiledRuleMeta {
    pub id: RuleId,
    pub rule_id: String,
    pub message: String,
    pub severity: Severity,
    pub mode: RuleMode,
    pub languages: Vec<LanguageId>,
    pub metadata: Option<serde_json::Value>,
    /// Whether the rule has a `fix` or `fix-regex`. Fixes are checked but not applied.
    pub has_fix: bool,
    pub sources: Vec<CompiledTaintClauseMeta>,
    pub sanitizers: Vec<CompiledTaintClauseMeta>,
    pub sinks: Vec<CompiledTaintClauseMeta>,
}

/// Opaque, immutable, `Send + Sync` compiled rule set produced by [`compile_rules`].
#[derive(Clone, Debug)]
pub struct CompiledRuleSet {
    meta: Vec<CompiledRuleMeta>,
    active_languages: Vec<LanguageId>,
    compiled_rules: Vec<CompiledRule>,
    plan: CompiledPlan,
}

/// Structural diff between two compiled rule sets, classifying each rule name into
/// presentation-only updates, recompile/re-match updates, additions, or removals.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuleSetDiff {
    /// Rules whose matching logic, languages, and mode are unchanged, but presentation metadata
    /// (`message`, `severity`, `metadata`) changed.
    pub presentation_only: Vec<String>,
    /// Rules whose matching logic, exactness, languages, or mode changed and must be re-matched.
    pub logic_changed: Vec<String>,
    /// Rules present only in the new rule set.
    pub added: Vec<String>,
    /// Rules removed from the old rule set.
    pub removed: Vec<String>,
}

impl RuleSetDiff {
    /// Returns true if no rules changed in either logic or membership.
    pub fn is_presentation_only(&self) -> bool {
        self.logic_changed.is_empty() && self.added.is_empty() && self.removed.is_empty()
    }
}

impl CompiledRuleSet {
    /// Returns the number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.meta.len()
    }

    /// The number of rules whose `fix` or `fix-regex` is not applied.
    pub fn rules_with_fix(&self) -> usize {
        self.meta.iter().filter(|rule| rule.has_fix).count()
    }

    /// Returns read-only metadata for all compiled rules in deterministic input order.
    pub fn rules(&self) -> &[CompiledRuleMeta] {
        &self.meta
    }

    /// Returns the sorted, deduplicated set of languages active in this rule set.
    pub fn active_languages(&self) -> &[LanguageId] {
        &self.active_languages
    }

    /// Returns a subset rule set containing only the rules matching `rule_ids`, preserving
    /// each rule's original [`RuleId`].
    pub fn subset_by_ids(&self, rule_ids: &[RuleId]) -> CompiledRuleSet {
        let id_set: FxHashSet<RuleId> = rule_ids.iter().copied().collect();
        let mut meta = Vec::new();
        let mut compiled_rules = Vec::new();
        let mut lang_set = BTreeSet::new();
        for (m, c) in self.meta.iter().zip(self.compiled_rules.iter()) {
            if id_set.contains(&m.id) {
                for &lang in &m.languages {
                    lang_set.insert(lang);
                }
                meta.push(m.clone());
                compiled_rules.push(c.clone());
            }
        }
        let plan = CompiledPlan::build(&meta, &compiled_rules);
        CompiledRuleSet {
            meta,
            active_languages: lang_set.into_iter().collect(),
            compiled_rules,
            plan,
        }
    }

    /// The rules whose results may differ in a file of `language` in which something no longer
    /// has one of the names in `changed`, or has it now. Every other rule finds the same.
    pub fn rules_that_tell(&self, language: LanguageId, changed: &BTreeSet<&str>) -> Vec<RuleId> {
        self.plan.names.that_tell(language, changed)
    }

    /// Whether one of `rules` could find something in a text of `language`. `words` are the
    /// identifiers of the text and the parts of the names that are given to it.
    pub fn may_find(
        &self,
        rules: &[RuleId],
        language: LanguageId,
        words: &FxHashSet<&str>,
    ) -> bool {
        self.plan
            .may_find(language, words, |rule| rules.contains(&self.meta[rule].id))
    }

    /// Compares `self` (old) against `next` (new) by rule name, separating presentation-only
    /// metadata updates from pattern/exactness/language/mode changes.
    pub fn diff_against(&self, next: &CompiledRuleSet) -> RuleSetDiff {
        let old_map: FxHashMap<&str, (usize, &CompiledRuleMeta, &CompiledRule)> = self
            .meta
            .iter()
            .zip(self.compiled_rules.iter())
            .enumerate()
            .map(|(i, (m, c))| (m.rule_id.as_str(), (i, m, c)))
            .collect();
        let next_map: FxHashMap<&str, (usize, &CompiledRuleMeta, &CompiledRule)> = next
            .meta
            .iter()
            .zip(next.compiled_rules.iter())
            .enumerate()
            .map(|(i, (m, c))| (m.rule_id.as_str(), (i, m, c)))
            .collect();

        let mut diff = RuleSetDiff::default();
        for (name, (_, om, oc)) in &old_map {
            match next_map.get(name) {
                None => diff.removed.push((*name).to_string()),
                Some((_, nm, nc)) => {
                    let logic_eq = om.mode == nm.mode
                        && om.languages == nm.languages
                        && om.sources == nm.sources
                        && om.sanitizers == nm.sanitizers
                        && om.sinks == nm.sinks
                        && oc == nc;
                    if !logic_eq {
                        diff.logic_changed.push((*name).to_string());
                    } else if om.message != nm.message
                        || om.severity != nm.severity
                        || om.metadata != nm.metadata
                    {
                        diff.presentation_only.push((*name).to_string());
                    }
                }
            }
        }
        for name in next_map.keys() {
            if !old_map.contains_key(name) {
                diff.added.push((*name).to_string());
            }
        }
        diff.presentation_only.sort();
        diff.logic_changed.sort();
        diff.added.sort();
        diff.removed.sort();
        diff
    }

    #[cfg(feature = "naive-reference")]
    pub(crate) fn compiled_rules(&self) -> &[CompiledRule] {
        &self.compiled_rules
    }

    pub(crate) fn plan(&self) -> &CompiledPlan {
        &self.plan
    }
}

pub(crate) struct RawIndirectSinkHint<'a> {
    pub(crate) call: DirectCallPatternSpec,
    pub(crate) focus_arg_index: Option<usize>,
    pub(crate) excluded_calls: Vec<DirectCallPatternSpec>,
    pub(crate) insides: &'a [Vec<ParsedPattern>],
}

pub(crate) fn collect_raw_indirect_sink_hints<'a>(
    formula: &'a CompiledFormula,
    language: LanguageId,
    out: &mut Vec<RawIndirectSinkHint<'a>>,
) {
    match formula {
        CompiledFormula::Pattern { patterns, .. } => {
            if let Some(pat) = patterns.iter().find(|p| p.language == language)
                && let Some((call, focus_arg_index)) = extract_direct_call_hint(pat, None)
            {
                out.push(RawIndirectSinkHint {
                    call,
                    focus_arg_index,
                    excluded_calls: Vec::new(),
                    insides: &[],
                });
            }
        }
        CompiledFormula::Either { alternatives } => {
            for alt in alternatives {
                collect_raw_indirect_sink_hints(alt, language, out);
            }
        }
        CompiledFormula::Conjunction {
            positives,
            insides,
            nots,
            not_insides,
            regexes,
            focus_metavariable,
        } => {
            if positives.len() != 1 || !not_insides.is_empty() || !regexes.is_empty() {
                return;
            }
            // Extract direct-call `pattern-not` exclusions; bail if any `pattern-not` is not a direct call
            // so we never violate a complex exclusion.
            let mut excluded_calls = Vec::new();
            for not_group in nots {
                let Some(not_pat) = not_group.iter().find(|p| p.language == language) else {
                    continue;
                };
                let Some((excl, _)) = extract_direct_call_hint(not_pat, None) else {
                    return;
                };
                excluded_calls.push(excl);
            }
            match &positives[0] {
                CompiledFormula::Pattern { patterns, .. } => {
                    if let Some(pat) = patterns.iter().find(|p| p.language == language)
                        && let Some((call, focus_arg_index)) =
                            extract_direct_call_hint(pat, focus_metavariable.as_deref())
                    {
                        out.push(RawIndirectSinkHint {
                            call,
                            focus_arg_index,
                            excluded_calls,
                            insides: insides.as_slice(),
                        });
                    }
                }
                other => {
                    let start = out.len();
                    collect_raw_indirect_sink_hints(other, language, out);
                    for hint in &mut out[start..] {
                        hint.excluded_calls.extend(excluded_calls.iter().cloned());
                        if !insides.is_empty() && hint.insides.is_empty() {
                            hint.insides = insides.as_slice();
                        }
                    }
                }
            }
        }
    }
}

fn extract_direct_call_hint(
    pat: &ParsedPattern,
    focus_mv: Option<&str>,
) -> Option<(DirectCallPatternSpec, Option<usize>)> {
    let root_kids = pat.ast.child_ids(pat.ast.root);
    if root_kids.len() != 1 {
        return None;
    }
    let mut target = root_kids[0];
    if pat.ast.node(target).kind == AstNodeKind::ExprStmt {
        let sk = pat.ast.child_ids(target);
        if sk.len() == 1 {
            target = sk[0];
        }
    }
    if pat.ast.node(target).kind != AstNodeKind::Call || is_new_expression(&pat.ast, target) {
        return None;
    }
    let call_kids = pat.ast.child_ids(target);
    let &callee_id = call_kids.first()?;
    if pat.ast.node(callee_id).kind != AstNodeKind::Identifier {
        return None;
    }
    let callee_name = pat.ast.node_text(callee_id).to_string();

    let mut args = Vec::new();
    let mut has_arg_ellipsis = false;
    let mut focus_arg_index = None;
    let mut arg_pos = 0usize;

    for &arg_id in &call_kids[1..] {
        let node = pat.ast.node(arg_id);
        match node.kind {
            AstNodeKind::Hole {
                kind: HoleKind::ArgumentEllipsis,
                ..
            } => {
                has_arg_ellipsis = true;
            }
            AstNodeKind::Hole {
                kind: HoleKind::Metavariable,
                index,
            } => {
                if let Some(mv_name) = focus_mv
                    && let Some(hole) = pat.holes.get(index as usize)
                    && let PatternHoleKind::Metavariable { name } = &hole.kind
                    && name == mv_name
                {
                    focus_arg_index = Some(arg_pos);
                }
                args.push(IndirectArgConstraint::Any);
                arg_pos += 1;
            }
            AstNodeKind::Hole {
                kind: HoleKind::StringContent,
                index,
            } => {
                if let Some(mv_name) = focus_mv
                    && let Some(hole) = pat.holes.get(index as usize)
                    && let PatternHoleKind::Metavariable { name } = &hole.kind
                    && name == mv_name
                {
                    focus_arg_index = Some(arg_pos);
                }
                args.push(IndirectArgConstraint::Literal(content_wildcard(
                    &pat.ast, arg_id,
                )));
                arg_pos += 1;
            }
            AstNodeKind::Hole {
                kind: HoleKind::Ellipsis,
                ..
            } => {
                args.push(IndirectArgConstraint::Any);
                arg_pos += 1;
            }
            AstNodeKind::Literal => {
                args.push(IndirectArgConstraint::Literal(
                    pat.ast.node_text(arg_id).trim().to_string(),
                ));
                arg_pos += 1;
            }
            _ => {
                args.push(IndirectArgConstraint::Any);
                arg_pos += 1;
            }
        }
    }

    // If a focus metavariable was specified but did not match a direct argument slot, skip hint extraction.
    if focus_mv.is_some() && focus_arg_index.is_none() {
        return None;
    }

    Some((
        DirectCallPatternSpec {
            callee_name,
            args,
            has_arg_ellipsis,
        },
        focus_arg_index,
    ))
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(crate) enum CompiledRule {
    Search {
        formula: CompiledFormula,
    },
    Taint {
        sources: Vec<CompiledTaintClause>,
        sanitizers: Vec<CompiledTaintClause>,
        sinks: Vec<CompiledTaintClause>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(crate) struct CompiledTaintClause {
    pub(crate) kind: TaintClauseKind,
    pub(crate) exact: bool,
    pub(crate) formula: CompiledFormula,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CompiledFormula {
    Pattern {
        patterns: Vec<ParsedPattern>,
        /// Whether it comes from `pattern-inside`, see [`MatchHit::surrounds`].
        ///
        /// [`MatchHit::surrounds`]: crate::matcher::MatchHit::surrounds
        surrounds: bool,
    },
    Either {
        alternatives: Vec<CompiledFormula>,
    },
    Conjunction {
        positives: Vec<CompiledFormula>,
        insides: Vec<Vec<ParsedPattern>>,
        nots: Vec<Vec<ParsedPattern>>,
        not_insides: Vec<Vec<ParsedPattern>>,
        /// What the text of a metavariable has to match.
        regexes: Vec<(String, TextRegex)>,
        focus_metavariable: Option<String>,
    },
}

impl CompiledFormula {
    /// Whether some of its matches may only lie around those of other patterns.
    pub(crate) fn may_surround(&self) -> bool {
        match self {
            Self::Pattern { surrounds, .. } => *surrounds,
            Self::Either { alternatives } => alternatives.iter().any(Self::may_surround),
            Self::Conjunction { positives, .. } => positives.iter().all(Self::may_surround),
        }
    }
}

struct CompileCtx<'a, 'b> {
    languages: &'a [LanguageId],
    rule_id: Option<&'a str>,
    index: &'a SourceIndex<'a>,
    host: &'a dyn PatternLanguageHost,
    errors: &'b mut Vec<RuleConfigError>,
}

impl<'a, 'b> CompileCtx<'a, 'b> {
    fn push_error(
        &mut self,
        code: RuleConfigErrorCode,
        location: octo_core::YamlLocation,
        span_text: Option<String>,
        message: impl Into<String>,
    ) {
        self.errors.push(RuleConfigError::new(
            code,
            self.rule_id.map(str::to_string),
            location,
            span_text,
            message,
        ));
    }

    fn push_unexpected_key(&mut self, key: &str, span: saphyr_parser::Span, context: &str) {
        let code = classify_unknown_key(key);
        let msg = format_unknown_key_error(key, code, context);
        self.push_error(
            code,
            self.index.location_from_span(span),
            Some(key.to_string()),
            msg,
        );
    }
}

/// Atomically compiles and validates all supplied YAML rule sources.
///
/// Fails closed on any syntax error, duplicate key, duplicate rule ID, unsupported operator,
/// unsupported option, unbound focus metavariable, invalid rule shape, or malformed pattern.
pub fn compile_rules(
    sources: &[RuleSource<'_>],
    host: &dyn PatternLanguageHost,
) -> Result<CompiledRuleSet, Vec<RuleConfigError>> {
    let mut errors = Vec::new();
    let mut seen_ids: FxHashMap<String, String> = FxHashMap::default();
    let mut meta = Vec::new();
    let mut compiled_rules = Vec::new();
    let mut lang_set = BTreeSet::new();

    for source in sources {
        let index = SourceIndex::new(source.file, source.content);
        let docs = match MarkedYaml::load_from_str(source.content) {
            Ok(docs) => docs,
            Err(err) => {
                let loc = index.location_from_marker(*err.marker());
                errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    None,
                    loc,
                    None,
                    format!("failed to parse YAML rule file: {}", err.info()),
                ));
                continue;
            }
        };

        if docs.is_empty() {
            errors.push(RuleConfigError::new(
                RuleConfigErrorCode::RuleShape,
                None,
                index.location_from_marker(saphyr_parser::Marker::new(0, 1, 0)),
                None,
                "YAML rule file is empty; expected a top-level `rules:` mapping",
            ));
            continue;
        }
        if docs.len() > 1 {
            errors.push(RuleConfigError::new(
                RuleConfigErrorCode::RuleShape,
                None,
                index.location_from_span(docs[1].span),
                None,
                "multiple YAML documents in a single rule file are not supported",
            ));
            continue;
        }

        let root = &docs[0];
        let YamlData::Mapping(top_map) = &root.data else {
            errors.push(RuleConfigError::new(
                RuleConfigErrorCode::RuleShape,
                None,
                index.location_from_span(root.span),
                index.slice_span(root.span),
                "top-level YAML value must be a mapping containing `rules:`",
            ));
            continue;
        };

        let mut rules_node = None;
        for (key_node, val_node) in top_map {
            let Some(key) = as_str(key_node) else {
                errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    None,
                    index.location_from_span(key_node.span),
                    index.slice_span(key_node.span),
                    "top-level YAML keys must be strings",
                ));
                continue;
            };
            if key == "rules" {
                rules_node = Some(val_node);
            } else {
                let code = classify_unknown_key(key);
                errors.push(RuleConfigError::new(
                    code,
                    None,
                    index.location_from_span(key_node.span),
                    Some(key.to_string()),
                    format!("unexpected top-level key `{key}`; only `rules` is supported"),
                ));
            }
        }

        let Some(rules_node) = rules_node else {
            errors.push(RuleConfigError::new(
                RuleConfigErrorCode::RuleShape,
                None,
                index.location_from_span(root.span),
                None,
                "missing required top-level `rules:` sequence",
            ));
            continue;
        };

        let YamlData::Sequence(rule_items) = &rules_node.data else {
            errors.push(RuleConfigError::new(
                RuleConfigErrorCode::RuleShape,
                None,
                index.location_from_span(rules_node.span),
                index.slice_span(rules_node.span),
                "`rules` must be a YAML sequence of rule mappings",
            ));
            continue;
        };

        for rule_node in rule_items {
            if let Some((rule_meta, compiled_rule)) = compile_single_rule(
                rule_node,
                meta.len() as u32,
                &index,
                host,
                &mut seen_ids,
                &mut errors,
            ) {
                for &lang in &rule_meta.languages {
                    lang_set.insert(lang);
                }
                meta.push(rule_meta);
                compiled_rules.push(compiled_rule);
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let plan = CompiledPlan::build(&meta, &compiled_rules);

    Ok(CompiledRuleSet {
        meta,
        active_languages: lang_set.into_iter().collect(),
        compiled_rules,
        plan,
    })
}

fn compile_single_rule(
    rule_node: &MarkedYaml<'_>,
    next_rule_id: u32,
    index: &SourceIndex<'_>,
    host: &dyn PatternLanguageHost,
    seen_ids: &mut FxHashMap<String, String>,
    errors: &mut Vec<RuleConfigError>,
) -> Option<(CompiledRuleMeta, CompiledRule)> {
    let YamlData::Mapping(map) = &rule_node.data else {
        errors.push(RuleConfigError::new(
            RuleConfigErrorCode::RuleShape,
            None,
            index.location_from_span(rule_node.span),
            index.slice_span(rule_node.span),
            "each entry in `rules` must be a YAML mapping",
        ));
        return None;
    };

    let err_count_before = errors.len();

    // First extract rule `id` if present so every subsequent diagnostic carries it.
    let mut rule_id_opt: Option<String> = None;
    let mut id_node_opt = None;
    for (k, v) in map {
        if as_str(k) == Some("id") {
            id_node_opt = Some(v);
            if let Some(s) = as_str(v)
                && !s.is_empty()
            {
                rule_id_opt = Some(s.to_string());
            }
        }
    }

    match id_node_opt {
        None => {
            errors.push(RuleConfigError::new(
                RuleConfigErrorCode::RuleShape,
                None,
                index.location_from_span(rule_node.span),
                None,
                "rule is missing required string field `id`",
            ));
        }
        Some(v) => match as_str(v) {
            Some(s) if !s.is_empty() => {
                let loc = index.location_from_span(v.span);
                if let Some(prev_loc) = seen_ids.get(s) {
                    errors.push(RuleConfigError::new(
                        RuleConfigErrorCode::DuplicateRuleId,
                        Some(s.to_string()),
                        loc,
                        Some(s.to_string()),
                        format!(
                            "duplicate rule id `{s}` (first defined at {prev_loc}); rule IDs must be unique across all loaded files"
                        ),
                    ));
                } else {
                    seen_ids.insert(s.to_string(), loc.to_string());
                }
            }
            _ => {
                errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    None,
                    index.location_from_span(v.span),
                    index.slice_span(v.span),
                    "rule field `id` must be a non-empty string",
                ));
            }
        },
    }

    let mut message: Option<String> = None;
    let mut severity: Option<Severity> = None;
    let mut mode: RuleMode = RuleMode::Search;
    let mut languages: Vec<LanguageId> = Vec::new();
    let mut metadata: Option<serde_json::Value> = None;
    let mut has_fix = false;
    let mut search_roots: Vec<(&str, &MarkedYaml<'_>, &MarkedYaml<'_>)> = Vec::new();
    let mut sources_node: Option<&MarkedYaml<'_>> = None;
    let mut sanitizers_node: Option<&MarkedYaml<'_>> = None;
    let mut sinks_node: Option<&MarkedYaml<'_>> = None;
    let mut taint_keys_seen: Vec<(&str, &MarkedYaml<'_>)> = Vec::new();
    let mut invalid_search_roots: Vec<(&str, &MarkedYaml<'_>)> = Vec::new();

    for (k_node, v_node) in map {
        let Some(key) = as_str(k_node) else {
            errors.push(RuleConfigError::new(
                RuleConfigErrorCode::RuleShape,
                rule_id_opt.clone(),
                index.location_from_span(k_node.span),
                index.slice_span(k_node.span),
                "rule keys must be strings",
            ));
            continue;
        };

        match key {
            "id" => {}
            "message" => match as_str(v_node) {
                Some(s) => message = Some(s.to_string()),
                None => errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    rule_id_opt.clone(),
                    index.location_from_span(v_node.span),
                    index.slice_span(v_node.span),
                    "rule field `message` must be a string",
                )),
            },
            "severity" => match as_str(v_node).and_then(Severity::parse) {
                Some(s) => severity = Some(s),
                None => errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    rule_id_opt.clone(),
                    index.location_from_span(v_node.span),
                    index.slice_span(v_node.span),
                    "rule field `severity` must be one of INFO, WARNING, ERROR, LOW, MEDIUM, HIGH, or CRITICAL",
                )),
            },
            "mode" => match as_str(v_node).and_then(RuleMode::parse) {
                Some(m) => mode = m,
                None => errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    rule_id_opt.clone(),
                    index.location_from_span(v_node.span),
                    index.slice_span(v_node.span),
                    "rule field `mode` must be `search` or `taint`",
                )),
            },
            "languages" => {
                let YamlData::Sequence(items) = &v_node.data else {
                    errors.push(RuleConfigError::new(
                        RuleConfigErrorCode::RuleShape,
                        rule_id_opt.clone(),
                        index.location_from_span(v_node.span),
                        index.slice_span(v_node.span),
                        "rule field `languages` must be a non-empty sequence of language tags",
                    ));
                    continue;
                };
                if items.is_empty() {
                    errors.push(RuleConfigError::new(
                        RuleConfigErrorCode::RuleShape,
                        rule_id_opt.clone(),
                        index.location_from_span(v_node.span),
                        Some("languages".to_string()),
                        "rule field `languages` must not be empty",
                    ));
                    continue;
                }
                for item in items {
                    let Some(tag) = as_str(item) else {
                        errors.push(RuleConfigError::new(
                            RuleConfigErrorCode::RuleShape,
                            rule_id_opt.clone(),
                            index.location_from_span(item.span),
                            index.slice_span(item.span),
                            "each entry in `languages` must be a string tag",
                        ));
                        continue;
                    };
                    match LanguageId::from_tag(tag) {
                        Some(lang) => {
                            if !languages.contains(&lang) {
                                languages.push(lang);
                            }
                        }
                        None => {
                            errors.push(RuleConfigError::new(
                                RuleConfigErrorCode::RuleShape,
                                rule_id_opt.clone(),
                                index.location_from_span(item.span),
                                Some(tag.to_string()),
                                format!(
                                    "unknown language tag `{tag}`; valid tags are python, go, c, cpp"
                                ),
                            ));
                        }
                    }
                }
            }
            "metadata" => match yaml_to_json(v_node) {
                Ok(val) => metadata = Some(val),
                Err((span, msg)) => errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    rule_id_opt.clone(),
                    index.location_from_span(span),
                    index.slice_span(span),
                    msg,
                )),
            },
            "fix" | "fix-regex" => match check_fix(key, v_node) {
                Ok(()) => has_fix = true,
                Err((span, msg)) => errors.push(RuleConfigError::new(
                    RuleConfigErrorCode::RuleShape,
                    rule_id_opt.clone(),
                    index.location_from_span(span),
                    index.slice_span(span),
                    msg,
                )),
            },
            "pattern" | "patterns" | "pattern-either" => {
                search_roots.push((key, k_node, v_node));
            }
            "pattern-inside" | "pattern-not" | "focus-metavariable" => {
                invalid_search_roots.push((key, k_node));
            }
            "pattern-sources" => {
                sources_node = Some(v_node);
                taint_keys_seen.push((key, k_node));
            }
            "pattern-sanitizers" => {
                sanitizers_node = Some(v_node);
                taint_keys_seen.push((key, k_node));
            }
            "pattern-sinks" => {
                sinks_node = Some(v_node);
                taint_keys_seen.push((key, k_node));
            }
            other => {
                let code = classify_unknown_key(other);
                let msg = format_unknown_key_error(other, code, "rule");
                errors.push(RuleConfigError::new(
                    code,
                    rule_id_opt.clone(),
                    index.location_from_span(k_node.span),
                    Some(other.to_string()),
                    msg,
                ));
            }
        }
    }

    if message.is_none() {
        errors.push(RuleConfigError::new(
            RuleConfigErrorCode::RuleShape,
            rule_id_opt.clone(),
            index.location_from_span(rule_node.span),
            None,
            "rule is missing required string field `message`",
        ));
    }
    if severity.is_none() {
        errors.push(RuleConfigError::new(
            RuleConfigErrorCode::RuleShape,
            rule_id_opt.clone(),
            index.location_from_span(rule_node.span),
            None,
            "rule is missing required field `severity`",
        ));
    }
    if !map.iter().any(|(k, _)| as_str(k) == Some("languages")) {
        errors.push(RuleConfigError::new(
            RuleConfigErrorCode::RuleShape,
            rule_id_opt.clone(),
            index.location_from_span(rule_node.span),
            None,
            "rule is missing required field `languages`",
        ));
    }

    let mut ctx = CompileCtx {
        languages: &languages,
        rule_id: rule_id_opt.as_deref(),
        index,
        host,
        errors,
    };

    let mut compiled_rule = None;
    let mut sources_meta = Vec::new();
    let mut sanitizers_meta = Vec::new();
    let mut sinks_meta = Vec::new();

    match mode {
        RuleMode::Search => {
            for (key, k_node) in taint_keys_seen {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    index.location_from_span(k_node.span),
                    Some(key.to_string()),
                    format!("taint key `{key}` is not allowed when `mode` is `search`"),
                );
            }
            for (key, k_node) in invalid_search_roots {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    index.location_from_span(k_node.span),
                    Some(key.to_string()),
                    format!(
                        "`{key}` cannot be used as a standalone root formula; wrap it inside `patterns`"
                    ),
                );
            }
            if search_roots.len() != 1 {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    index.location_from_span(rule_node.span),
                    None,
                    format!(
                        "search rules require exactly one positive root formula (`pattern`, `patterns`, or `pattern-either`), found {}",
                        search_roots.len()
                    ),
                );
            } else if !ctx.languages.is_empty() {
                let (key, _, v_node) = search_roots[0];
                if let Some((formula, _)) = compile_positive_formula(key, v_node, &mut ctx) {
                    compiled_rule = Some(CompiledRule::Search { formula });
                }
            }
        }
        RuleMode::Taint => {
            for (key, k_node, _) in search_roots {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    index.location_from_span(k_node.span),
                    Some(key.to_string()),
                    format!("search root key `{key}` is not allowed when `mode` is `taint`"),
                );
            }
            for (key, k_node) in invalid_search_roots {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    index.location_from_span(k_node.span),
                    Some(key.to_string()),
                    format!("`{key}` is not allowed at rule root when `mode` is `taint`"),
                );
            }

            let sources = compile_taint_clauses(
                TaintClauseKind::Source,
                "pattern-sources",
                sources_node,
                true,
                rule_node,
                &mut ctx,
            );
            let sinks = compile_taint_clauses(
                TaintClauseKind::Sink,
                "pattern-sinks",
                sinks_node,
                true,
                rule_node,
                &mut ctx,
            );
            let sanitizers = compile_taint_clauses(
                TaintClauseKind::Sanitizer,
                "pattern-sanitizers",
                sanitizers_node,
                false,
                rule_node,
                &mut ctx,
            );

            sources_meta = extract_clause_meta(&sources);
            sanitizers_meta = extract_clause_meta(&sanitizers);
            sinks_meta = extract_clause_meta(&sinks);

            compiled_rule = Some(CompiledRule::Taint {
                sources,
                sanitizers,
                sinks,
            });
        }
    }

    if let Some(rule) = &compiled_rule
        && let Some(name) = metavariable_in_string_and_code(rule)
    {
        errors.push(RuleConfigError::new(
            RuleConfigErrorCode::UnsupportedOperator,
            rule_id_opt.clone(),
            index.location_from_span(rule_node.span),
            Some(name.clone()),
            format!(
                "using `{name}` both as the content of a string (`\"{name}\"`, or a text of an f-string) and as code is not supported in this profile"
            ),
        ));
    }

    if errors.len() != err_count_before {
        return None;
    }

    let id = RuleId(next_rule_id);
    Some((
        CompiledRuleMeta {
            id,
            rule_id: rule_id_opt?,
            message: message?,
            severity: severity?,
            mode,
            languages,
            metadata,
            has_fix,
            sources: sources_meta,
            sanitizers: sanitizers_meta,
            sinks: sinks_meta,
        },
        compiled_rule?,
    ))
}

/// Checks the shape of a `fix` or `fix-regex`, which is all that is done with it. Returns what is
/// wrong and where.
fn check_fix(key: &str, value: &MarkedYaml<'_>) -> Result<(), (Span, String)> {
    if key == "fix" {
        return match as_str(value) {
            Some(_) => Ok(()),
            None => Err((value.span, "rule field `fix` must be a string".to_string())),
        };
    }
    let YamlData::Mapping(map) = &value.data else {
        let message = "rule field `fix-regex` must be a mapping with `regex` and `replacement`";
        return Err((value.span, message.to_string()));
    };
    for (key, setting) in map {
        let name = as_str(key).unwrap_or_default();
        let (valid, expected) = match name {
            "regex" | "replacement" => (as_str(setting).is_some(), "a string"),
            "count" => (
                matches!(setting.data, YamlData::Value(Scalar::Integer(_))),
                "an integer",
            ),
            _ => return Err((key.span, format!("unexpected key `{name}` in `fix-regex`"))),
        };
        if !valid {
            let message = format!("`{name}` in `fix-regex` must be {expected}");
            return Err((setting.span, message));
        }
    }
    for required in ["regex", "replacement"] {
        if !map.iter().any(|(name, _)| as_str(name) == Some(required)) {
            return Err((value.span, format!("`fix-regex` is missing `{required}`")));
        }
    }
    Ok(())
}

/// A metavariable that one formula uses both as `"$X"` (string content) and as `$X` (code).
/// Unifying the two is not supported.
fn metavariable_in_string_and_code(rule: &CompiledRule) -> Option<String> {
    let formulas: Vec<&CompiledFormula> = match rule {
        CompiledRule::Search { formula } => vec![formula],
        CompiledRule::Taint {
            sources,
            sanitizers,
            sinks,
        } => sources
            .iter()
            .chain(sanitizers)
            .chain(sinks)
            .map(|clause| &clause.formula)
            .collect(),
    };
    formulas
        .into_iter()
        .find_map(|formula| metavariable_uses(formula).err())
}

/// The metavariables a formula uses as string content and as code.
#[derive(Default)]
struct MetavariableUses {
    in_string: BTreeSet<String>,
    in_code: BTreeSet<String>,
}

impl MetavariableUses {
    fn of_patterns(patterns: &[ParsedPattern]) -> Result<Self, String> {
        let mut uses = Self::default();
        for pattern in patterns {
            let mut own = Self::default();
            for node in &pattern.ast.nodes {
                let AstNodeKind::Hole { kind, index } = node.kind else {
                    continue;
                };
                let hole = pattern.holes.get(index as usize).map(|h| &h.kind);
                let Some(PatternHoleKind::Metavariable { name }) = hole else {
                    continue;
                };
                if kind == HoleKind::StringContent {
                    own.in_string.insert(name.clone());
                } else {
                    own.in_code.insert(name.clone());
                }
            }
            if let Some(name) = own.in_string.intersection(&own.in_code).next() {
                return Err(name.clone());
            }
            uses.add(own);
        }
        Ok(uses)
    }

    fn add(&mut self, other: Self) {
        self.in_string.extend(other.in_string);
        self.in_code.extend(other.in_code);
    }

    /// A name that one of the two uses as string content and the other as code.
    fn conflict<'a>(&'a self, other: &'a Self) -> Option<&'a String> {
        let one_way = self.in_string.intersection(&other.in_code).next();
        one_way.or_else(|| self.in_code.intersection(&other.in_string).next())
    }
}

/// Fails with a name that can bind both ways in one match. The branches of an `either` bind
/// independently of each other; the parts of a conjunction bind together.
fn metavariable_uses(formula: &CompiledFormula) -> Result<MetavariableUses, String> {
    let mut uses = MetavariableUses::default();
    match formula {
        CompiledFormula::Pattern { patterns, .. } => {
            return MetavariableUses::of_patterns(patterns);
        }
        CompiledFormula::Either { alternatives } => {
            for alternative in alternatives {
                uses.add(metavariable_uses(alternative)?);
            }
        }
        CompiledFormula::Conjunction {
            positives,
            insides,
            nots,
            not_insides,
            ..
        } => {
            let mut together = |part: MetavariableUses| match uses.conflict(&part) {
                Some(name) => Err(name.clone()),
                None => {
                    uses.add(part);
                    Ok(())
                }
            };
            for positive in positives {
                together(metavariable_uses(positive)?)?;
            }
            for patterns in insides {
                together(MetavariableUses::of_patterns(patterns)?)?;
            }
            // What an exclusion binds itself is not passed on, not even to the next one.
            for patterns in nots.iter().chain(not_insides) {
                let part = MetavariableUses::of_patterns(patterns)?;
                if let Some(name) = uses.conflict(&part) {
                    return Err(name.clone());
                }
            }
        }
    }
    Ok(uses)
}

fn extract_clause_meta(clauses: &[CompiledTaintClause]) -> Vec<CompiledTaintClauseMeta> {
    clauses
        .iter()
        .map(|c| CompiledTaintClauseMeta {
            kind: c.kind,
            exact: c.exact,
        })
        .collect()
}

fn compile_taint_clauses(
    kind: TaintClauseKind,
    field_name: &str,
    node_opt: Option<&MarkedYaml<'_>>,
    required: bool,
    rule_node: &MarkedYaml<'_>,
    ctx: &mut CompileCtx<'_, '_>,
) -> Vec<CompiledTaintClause> {
    let Some(node) = node_opt else {
        if required {
            ctx.push_error(
                RuleConfigErrorCode::RuleShape,
                ctx.index.location_from_span(rule_node.span),
                Some(field_name.to_string()),
                format!("taint rule is missing required field `{field_name}`"),
            );
        }
        return Vec::new();
    };

    let YamlData::Sequence(entries) = &node.data else {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(node.span),
            ctx.index.slice_span(node.span),
            format!("`{field_name}` must be a YAML sequence"),
        );
        return Vec::new();
    };

    if required && entries.is_empty() {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(node.span),
            Some(field_name.to_string()),
            format!("taint field `{field_name}` must not be empty"),
        );
        return Vec::new();
    }

    let mut compiled = Vec::with_capacity(entries.len());
    for entry in entries {
        let YamlData::Mapping(map) = &entry.data else {
            ctx.push_error(
                RuleConfigErrorCode::RuleShape,
                ctx.index.location_from_span(entry.span),
                ctx.index.slice_span(entry.span),
                format!("each entry in `{field_name}` must be a YAML mapping"),
            );
            continue;
        };

        let mut exact = ExactnessDefaults::for_kind(kind);
        let mut formula_roots = Vec::new();

        for (k_node, v_node) in map {
            let Some(key) = as_str(k_node) else {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    ctx.index.location_from_span(k_node.span),
                    ctx.index.slice_span(k_node.span),
                    format!("keys inside `{field_name}` entries must be strings"),
                );
                continue;
            };
            match key {
                "exact" => match as_bool(v_node) {
                    Some(b) => exact = b,
                    None => ctx.push_error(
                        RuleConfigErrorCode::RuleShape,
                        ctx.index.location_from_span(v_node.span),
                        ctx.index.slice_span(v_node.span),
                        format!("`exact` in `{field_name}` must be a boolean (`true` or `false`)"),
                    ),
                },
                "pattern" | "patterns" | "pattern-either" => {
                    formula_roots.push((key, v_node));
                }
                other => {
                    ctx.push_unexpected_key(other, k_node.span, field_name);
                }
            }
        }

        if formula_roots.len() != 1 {
            ctx.push_error(
                RuleConfigErrorCode::RuleShape,
                ctx.index.location_from_span(entry.span),
                None,
                format!(
                    "each entry in `{field_name}` requires exactly one positive formula (`pattern`, `patterns`, or `pattern-either`), found {}",
                    formula_roots.len()
                ),
            );
            continue;
        }

        if !ctx.languages.is_empty() {
            let (key, v_node) = formula_roots[0];
            if let Some((formula, _)) = compile_positive_formula(key, v_node, ctx) {
                compiled.push(CompiledTaintClause {
                    kind,
                    exact,
                    formula,
                });
            }
        }
    }

    compiled
}

fn compile_positive_formula(
    key: &str,
    value_node: &MarkedYaml<'_>,
    ctx: &mut CompileCtx<'_, '_>,
) -> Option<(CompiledFormula, FxHashSet<String>)> {
    match key {
        "pattern" | "pattern-inside" => {
            let (patterns, bound) = compile_pattern_scalar(value_node, ctx)?;
            let surrounds = key == "pattern-inside";
            let formula = CompiledFormula::Pattern {
                patterns,
                surrounds,
            };
            Some((formula, bound))
        }
        "pattern-either" => {
            let YamlData::Sequence(items) = &value_node.data else {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    ctx.index.location_from_span(value_node.span),
                    ctx.index.slice_span(value_node.span),
                    "`pattern-either` must be a non-empty sequence of positive formulas",
                );
                return None;
            };
            if items.is_empty() {
                ctx.push_error(
                    RuleConfigErrorCode::RuleShape,
                    ctx.index.location_from_span(value_node.span),
                    Some("pattern-either".to_string()),
                    "`pattern-either` must contain at least one alternative formula",
                );
                return None;
            }

            let mut alternatives = Vec::with_capacity(items.len());
            let mut guaranteed_bound: Option<FxHashSet<String>> = None;

            for item in items {
                let Some((alt_key, alt_val)) =
                    extract_single_entry_map(item, "pattern-either", ctx)
                else {
                    continue;
                };
                match alt_key {
                    "pattern" | "patterns" | "pattern-either" | "pattern-inside" => {
                        if let Some((formula, alt_bound)) =
                            compile_positive_formula(alt_key, alt_val, ctx)
                        {
                            match &mut guaranteed_bound {
                                None => guaranteed_bound = Some(alt_bound),
                                Some(acc) => acc.retain(|m| alt_bound.contains(m)),
                            }
                            alternatives.push(formula);
                        }
                    }
                    other => {
                        ctx.push_unexpected_key(other, item.span, "pattern-either");
                    }
                }
            }

            Some((
                CompiledFormula::Either { alternatives },
                guaranteed_bound.unwrap_or_default(),
            ))
        }
        "patterns" => compile_conjunction(value_node, ctx),
        _ => None,
    }
}

/// Compiles a `metavariable-regex` to the metavariable and what its text has to match.
fn compile_metavariable_regex(
    value: &MarkedYaml<'_>,
    ctx: &mut CompileCtx<'_, '_>,
) -> Option<(String, TextRegex)> {
    let entries = || value.data.as_mapping().into_iter().flatten();
    let find = |wanted| entries().find(|(key, _)| as_str(key) == Some(wanted));
    let other = |key: &&str| !matches!(*key, "metavariable" | "regex");
    if let Some(key) = entries().filter_map(|(key, _)| as_str(key)).find(other) {
        ctx.push_unexpected_key(key, value.span, "metavariable-regex");
        return None;
    }
    let name = find("metavariable").and_then(|(_, name)| as_str(name));
    let regex = find("regex").and_then(|(_, regex)| Some((regex.span, as_str(regex)?)));
    let (code, span, message) = match (name, regex) {
        (Some(name), Some((span, regex))) if is_valid_metavariable_name(name) => {
            match TextRegex::new(regex) {
                Ok(regex) => return Some((name.to_string(), regex)),
                Err(reason) => (
                    RuleConfigErrorCode::UnsupportedOperator,
                    span,
                    format!("the expression of `metavariable-regex` cannot be used: {reason}"),
                ),
            }
        }
        _ => (
            RuleConfigErrorCode::RuleShape,
            value.span,
            "`metavariable-regex` needs a `metavariable` such as `$X` and a `regex`".to_string(),
        ),
    };
    let location = ctx.index.location_from_span(span);
    ctx.push_error(code, location, ctx.index.slice_span(span), message);
    None
}

fn compile_conjunction(
    value_node: &MarkedYaml<'_>,
    ctx: &mut CompileCtx<'_, '_>,
) -> Option<(CompiledFormula, FxHashSet<String>)> {
    let YamlData::Sequence(items) = &value_node.data else {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(value_node.span),
            ctx.index.slice_span(value_node.span),
            "`patterns` must be a non-empty sequence of clause mappings",
        );
        return None;
    };
    if items.is_empty() {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(value_node.span),
            Some("patterns".to_string()),
            "`patterns` must contain at least one positive matching term",
        );
        return None;
    }

    let mut positives = Vec::new();
    let mut nots = Vec::new();
    let mut not_insides = Vec::new();
    let mut regexes = Vec::new();
    let mut focus: Option<(String, saphyr_parser::Span)> = None;
    let mut bound: FxHashSet<String> = FxHashSet::default();
    let mut saw_positive = false;

    for item in items {
        let Some((clause_key, clause_val)) = extract_single_entry_map(item, "patterns", ctx) else {
            continue;
        };

        match clause_key {
            "pattern" | "patterns" | "pattern-either" | "pattern-inside" => {
                saw_positive = true;
                if let Some((formula, term_bound)) =
                    compile_positive_formula(clause_key, clause_val, ctx)
                {
                    bound.extend(term_bound);
                    positives.push(formula);
                }
            }
            "pattern-not" | "pattern-not-inside" => {
                if !matches!(&clause_val.data, YamlData::Value(saphyr::Scalar::String(_))) {
                    ctx.push_error(
                        RuleConfigErrorCode::UnsupportedOperator,
                        ctx.index.location_from_span(clause_val.span),
                        ctx.index.slice_span(clause_val.span),
                        format!(
                            "nested object form of `{clause_key}` is not supported; pass a string pattern"
                        ),
                    );
                    continue;
                }
                if let Some((patterns, _)) = compile_pattern_scalar(clause_val, ctx) {
                    match clause_key {
                        "pattern-not" => nots.push(patterns),
                        _ => not_insides.push(patterns),
                    }
                }
            }
            "metavariable-regex" => regexes.extend(compile_metavariable_regex(clause_val, ctx)),
            "focus-metavariable" => {
                if focus.is_some() {
                    ctx.push_error(
                        RuleConfigErrorCode::RuleShape,
                        ctx.index.location_from_span(item.span),
                        Some("focus-metavariable".to_string()),
                        "duplicate `focus-metavariable` inside the same `patterns` block is not supported",
                    );
                    continue;
                }
                if matches!(&clause_val.data, YamlData::Sequence(_)) {
                    ctx.push_error(
                        RuleConfigErrorCode::UnsupportedOperator,
                        ctx.index.location_from_span(clause_val.span),
                        ctx.index.slice_span(clause_val.span),
                        "list-valued `focus-metavariable` is not supported in this profile; specify a single metavariable",
                    );
                    continue;
                }
                let Some(mv) = as_str(clause_val) else {
                    ctx.push_error(
                        RuleConfigErrorCode::RuleShape,
                        ctx.index.location_from_span(clause_val.span),
                        ctx.index.slice_span(clause_val.span),
                        "`focus-metavariable` must be a single uppercase metavariable string like `$VALUE`",
                    );
                    continue;
                };
                if !is_valid_metavariable_name(mv) {
                    ctx.push_error(
                        RuleConfigErrorCode::RuleShape,
                        ctx.index.location_from_span(clause_val.span),
                        Some(mv.to_string()),
                        format!(
                            "invalid `focus-metavariable` name `{mv}`; expected `$` followed by uppercase ASCII letters, digits, or underscores"
                        ),
                    );
                    continue;
                }
                focus = Some((mv.to_string(), clause_val.span));
            }
            other => {
                ctx.push_unexpected_key(other, item.span, "patterns");
            }
        }
    }

    if !saw_positive {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(value_node.span),
            Some("patterns".to_string()),
            "`patterns` must contain at least one positive term (`pattern`, `patterns`, `pattern-either`, or `pattern-inside`)",
        );
        return None;
    }

    // Next to terms that all have a range of their own, a `pattern-inside` only filters. Otherwise
    // it is a term like the others, and its range can be the smallest.
    let has_range = |formula: &CompiledFormula| !formula.may_surround();
    let is_plain = |formula: &CompiledFormula| matches!(formula, CompiledFormula::Pattern { .. });
    let mut insides = Vec::new();
    if positives.iter().any(has_range) && positives.iter().all(|f| has_range(f) || is_plain(f)) {
        let (terms, filters): (Vec<_>, Vec<_>) = positives.into_iter().partition(has_range);
        positives = terms;
        insides.extend(filters.into_iter().filter_map(|filter| match filter {
            CompiledFormula::Pattern { patterns, .. } => Some(patterns),
            _ => None,
        }));
    }

    let focus_metavariable = if let Some((mv, mv_span)) = focus {
        if !bound.contains(&mv) {
            ctx.push_error(
                RuleConfigErrorCode::FocusUnbound,
                ctx.index.location_from_span(mv_span),
                Some(mv.clone()),
                format!(
                    "`focus-metavariable` `{mv}` is not guaranteed to be bound by every positive alternative in this `patterns` block"
                ),
            );
            None
        } else {
            Some(mv)
        }
    } else {
        None
    };

    Some((
        CompiledFormula::Conjunction {
            positives,
            insides,
            nots,
            not_insides,
            regexes,
            focus_metavariable,
        },
        bound,
    ))
}

/// Patterns that parse but that this profile cannot match, with the error each gets.
fn unmatchable_form(
    text: &str,
    pattern: &ParsedPattern,
) -> Option<(RuleConfigErrorCode, &'static str)> {
    let ast = &pattern.ast;
    let is_ellipsis = |id: AstNodeId| {
        matches!(
            ast.node(id).kind,
            AstNodeKind::Hole {
                kind: HoleKind::Ellipsis
                    | HoleKind::StatementEllipsis
                    | HoleKind::ParameterEllipsis
                    | HoleKind::ArgumentEllipsis,
                ..
            }
        )
    };
    let unsupported = |message| Some((RuleConfigErrorCode::UnsupportedOperator, message));
    if text.trim().trim_matches(';').trim().is_empty() {
        return unsupported("an empty statement matches nothing");
    }
    let mut alone = ast.root;
    while matches!(
        ast.node(alone).kind,
        AstNodeKind::Module | AstNodeKind::ExprStmt
    ) {
        match ast.child_ids(alone) {
            [only] => alone = *only,
            _ => break,
        }
    }
    if is_ellipsis(alone) {
        return unsupported("`...` on its own is not supported");
    }
    if ast.node(alone).kind == AstNodeKind::Block {
        return unsupported("a braced block on its own is not supported");
    }
    let parse = |message| Some((RuleConfigErrorCode::PatternParse, message));
    // `struct $S { ... };` reads `...` as a member, which nothing is.
    let is_member =
        |node: &AstNode| node.detail == AstNodeDetail::Container(ContainerKind::StructField);
    if ast.nodes.iter().enumerate().any(|(index, node)| {
        is_member(node)
            && matches!(
                ast.child_ids(AstNodeId(index as u32)),
                [only] if is_ellipsis(*only)
            )
    }) {
        return parse("`...` cannot stand for the members of an aggregate type");
    }
    if ast.language == LanguageId::Go
        && ast.nodes.iter().enumerate().any(|(index, node)| {
            node.kind == AstNodeKind::FunctionDef
                && ast
                    .child_ids(AstNodeId(index as u32))
                    .iter()
                    .any(|&child| is_ellipsis(child))
        })
    {
        return parse("`...` cannot be a function's name");
    }
    if ast.language != LanguageId::Python {
        return None;
    }
    let parent_of = |id: AstNodeId| ast.node(id).parent.map(|p| (p, ast.node(p).kind));
    (0..ast.nodes.len() as u32)
        .map(AstNodeId)
        .filter(|&id| is_ellipsis(id))
        .find_map(|id| {
            let (parent, kind) = parent_of(id)?;
            // The hole stands among a lambda's parameters, not in its body.
            if kind == AstNodeKind::Lambda && !ast.node_text(parent).starts_with("lambda") {
                return parse("`...` cannot be a lambda's parameters");
            }
            // `case ...:`
            let case_pattern = matches!(kind, AstNodeKind::Opaque(_))
                || (kind == AstNodeKind::Import
                    && parent_of(parent).is_some_and(|(_, k)| matches!(k, AstNodeKind::Opaque(_))));
            if case_pattern && ast.child_ids(parent).len() == 1 {
                return parse("`...` cannot be a case pattern");
            }
            None
        })
}

/// A metavariable among C++ template arguments stands for any one of them and binds nothing,
/// so it cannot also be used elsewhere in the pattern.
fn unbind_template_arguments(pattern: &mut ParsedPattern) -> Result<(), &'static str> {
    if pattern.ast.language != LanguageId::Cpp {
        return Ok(());
    }
    let ast = &pattern.ast;
    let mut nodes: BTreeSet<u32> = BTreeSet::new();
    for (index, node) in ast.nodes.iter().enumerate() {
        match node.kind {
            AstNodeKind::Hole { index, .. } => {
                nodes.insert(index);
            }
            AstNodeKind::Identifier => {
                let text = ast.node_text(AstNodeId(index as u32));
                let Some((_, arguments)) = text.split_once('<') else {
                    continue;
                };
                let arguments_tokens = tokens(arguments);
                let mut placed = hole_names(pattern)
                    .filter(|(name, _)| arguments_tokens.contains(name))
                    .peekable();
                if placed.peek().is_some()
                    && (has_several_arguments(arguments)
                        || placed.any(|(_, hole)| {
                            !matches!(hole.kind, PatternHoleKind::Metavariable { .. })
                        }))
                {
                    return Err(
                        "only a single metavariable or concrete arguments are supported in a \
                         template argument list",
                    );
                }
            }
            _ => {}
        }
    }
    let mut bound = BTreeSet::new();
    let mut in_arguments = BTreeSet::new();
    for (index, hole) in pattern.holes.iter().enumerate() {
        if let PatternHoleKind::Metavariable { name } = &hole.kind {
            if nodes.contains(&(index as u32)) {
                bound.insert(name.clone());
            } else {
                in_arguments.insert(name.clone());
            }
        }
    }
    if in_arguments.intersection(&bound).next().is_some() {
        return Err("a metavariable in a template argument cannot also be used elsewhere");
    }
    pattern
        .bound_metavars
        .retain(|name| !in_arguments.contains(name));
    Ok(())
}

/// Whether `arguments>`, the text after a `<`, has a comma outside any nested brackets.
fn has_several_arguments(arguments: &str) -> bool {
    let mut depth = 0i32;
    arguments.chars().any(|c| {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            _ => {}
        }
        c == ',' && depth == 0
    })
}

fn compile_pattern_scalar(
    value_node: &MarkedYaml<'_>,
    ctx: &mut CompileCtx<'_, '_>,
) -> Option<(Vec<ParsedPattern>, FxHashSet<String>)> {
    let Some(raw) = as_str(value_node) else {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(value_node.span),
            ctx.index.slice_span(value_node.span),
            "pattern value must be a string",
        );
        return None;
    };

    let mut parsed_list = Vec::with_capacity(ctx.languages.len());
    let mut guaranteed_bound: Option<FxHashSet<String>> = None;

    for &lang in ctx.languages {
        match ctx.host.parse_pattern(lang, raw) {
            Ok(mut parsed) => {
                if let Err(Refused { name, kind }) = lift_string_metavariables(&mut parsed) {
                    // Where a string or a text of an f-string is just the name, not in `"a $_"`.
                    let is_alone = |&(at, _): &(usize, &str)| {
                        raw[..at].ends_with(['"', '\'', '}'])
                            && raw[at + name.len()..].starts_with(['"', '\'', '{'])
                    };
                    let found = raw.match_indices(&name).find(is_alone);
                    let start = found.map_or(0, |(at, _)| at);
                    let span = ByteSpan::new(start as u32, (start + name.len()) as u32);
                    ctx.push_error(
                        RuleConfigErrorCode::PatternParse,
                        ctx.index.location_in_scalar(value_node.span, raw, span),
                        Some(name.clone()),
                        format!("failed to parse {lang} pattern: {kind} metavariable `{name}` is not supported in this profile"),
                    );
                    return None;
                }
                if let Some(literal) = find_regex_string(&parsed.ast) {
                    let start = raw.find(literal).unwrap_or(0);
                    let span = ByteSpan::new(start as u32, (start + literal.len()) as u32);
                    ctx.push_error(
                        RuleConfigErrorCode::UnsupportedOperator,
                        ctx.index.location_in_scalar(value_node.span, raw, span),
                        Some(literal.to_string()),
                        "regex string patterns (`\"=~/.../\"`) are not supported in this profile",
                    );
                    return None;
                }
                if let Some((code, message)) = unmatchable_form(raw, &parsed) {
                    let end = raw.trim_end().len() as u32;
                    ctx.push_error(
                        code,
                        ctx.index
                            .location_in_scalar(value_node.span, raw, ByteSpan::new(0, end)),
                        Some(raw.trim_end().to_string()),
                        message,
                    );
                    return None;
                }
                if let Err(message) = unbind_template_arguments(&mut parsed) {
                    let end = raw.trim_end().len() as u32;
                    ctx.push_error(
                        RuleConfigErrorCode::UnsupportedOperator,
                        ctx.index
                            .location_in_scalar(value_node.span, raw, ByteSpan::new(0, end)),
                        Some(raw.trim_end().to_string()),
                        message,
                    );
                    return None;
                }
                let bset: FxHashSet<String> = parsed.bound_metavars.iter().cloned().collect();
                match &mut guaranteed_bound {
                    None => guaranteed_bound = Some(bset),
                    Some(acc) => acc.retain(|m| bset.contains(m)),
                }
                parsed_list.push(parsed);
            }
            Err(err) => {
                let loc = ctx.index.location_in_scalar(value_node.span, raw, err.span);
                let s = (err.span.start as usize).min(raw.len());
                let e = (err.span.end as usize).min(raw.len()).max(s);
                let span_text = if s < e {
                    raw[s..e].to_string()
                } else {
                    raw.to_string()
                };
                ctx.push_error(
                    RuleConfigErrorCode::PatternParse,
                    loc,
                    Some(span_text),
                    format!("failed to parse {lang} pattern: {}", err.message),
                );
            }
        }
    }

    if parsed_list.len() != ctx.languages.len() {
        return None;
    }

    Some((parsed_list, guaranteed_bound.unwrap_or_default()))
}

fn extract_single_entry_map<'a>(
    item: &'a MarkedYaml<'a>,
    context: &str,
    ctx: &mut CompileCtx<'_, '_>,
) -> Option<(&'a str, &'a MarkedYaml<'a>)> {
    let YamlData::Mapping(map) = &item.data else {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(item.span),
            ctx.index.slice_span(item.span),
            format!("each entry in `{context}` must be a single-key YAML mapping"),
        );
        return None;
    };
    if map.len() != 1 {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(item.span),
            ctx.index.slice_span(item.span),
            format!(
                "each entry in `{context}` must have exactly 1 key, found {}",
                map.len()
            ),
        );
        return None;
    }
    let (k, v) = map.iter().next()?;
    let Some(key) = as_str(k) else {
        ctx.push_error(
            RuleConfigErrorCode::RuleShape,
            ctx.index.location_from_span(k.span),
            ctx.index.slice_span(k.span),
            format!("key in `{context}` entry must be a string"),
        );
        return None;
    };
    Some((key, v))
}

fn is_valid_metavariable_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('$') else {
        return false;
    };
    let mut chars = rest.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_uppercase() {
        return false;
    }
    chars.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn format_unknown_key_error(key: &str, code: RuleConfigErrorCode, context: &str) -> String {
    match code {
        RuleConfigErrorCode::UnsupportedOption => {
            format!("unsupported option `{key}` in `{context}` is not allowed in this profile")
        }
        RuleConfigErrorCode::UnsupportedOperator => {
            format!(
                "unsupported operator `{key}` in `{context}` is not implemented in this profile"
            )
        }
        _ if is_supported_but_misplaced_key(key) => {
            format!("`{key}` is not allowed inside `{context}`")
        }
        _ => format!("unexpected key `{key}` in `{context}`"),
    }
}

fn is_supported_but_misplaced_key(key: &str) -> bool {
    matches!(
        key,
        "pattern"
            | "patterns"
            | "pattern-either"
            | "pattern-inside"
            | "pattern-not"
            | "pattern-not-inside"
            | "metavariable-regex"
            | "focus-metavariable"
            | "pattern-sources"
            | "pattern-sanitizers"
            | "pattern-sinks"
            | "fix"
            | "fix-regex"
    )
}

fn classify_unknown_key(key: &str) -> RuleConfigErrorCode {
    if is_supported_but_misplaced_key(key) {
        return RuleConfigErrorCode::RuleShape;
    }
    match key {
        "options" | "min-version" | "max-version" => RuleConfigErrorCode::UnsupportedOption,
        "pattern-regex"
        | "pattern-not-regex"
        | "metavariable-pattern"
        | "metavariable-comparison"
        | "metavariable-analysis"
        | "metavariable-name"
        | "pattern-propagators"
        | "by-side-effect"
        | "paths"
        | "r2c-internal-project-depends-on"
        | "extract"
        | "dest-language"
        | "match"
        | "taint-focus-metavariable"
        | "label"
        | "requires"
        | "control"
        | "exact"
        | "validators"
        | "symmetrical"
        | "pattern-where-python"
        | "equivalence" => RuleConfigErrorCode::UnsupportedOperator,
        _ if key.starts_with("pattern-")
            || key.starts_with("metavariable-")
            || key.starts_with("taint-") =>
        {
            RuleConfigErrorCode::UnsupportedOperator
        }
        _ => RuleConfigErrorCode::RuleShape,
    }
}
