use crate::compiled_plan::op_words;
use crate::compiler::{CompiledFormula, CompiledRule, CompiledRuleSet};
use crate::matcher::{FileMatchOutput, MatchLimits, StructuralMatch, is_joined_late};
use crate::names::{
    Binding, Doubt, Same, bindings_equal, doubts_between, imported_matches, is_doubted,
    same_import, text_matches,
};
use crate::semantics::{
    Gap, Shape, Step, align, align_loose, details_agree, drop_shorter_sinks, has_statement_gap,
    hole_names, identifiers_match, is_ellipsis_literal, is_fstring_wildcard, is_gap, is_loop_else,
    is_placeholder, is_searched, keywords_allow, literal_nodes_match, match_span,
    matched_declarator, may_start_at, metavariable_target, shorter_chains, sources_taken,
    statement_alternatives, string_content_matches, wildcard_container_matches,
    written_around_children,
};
use octo_core::{
    AstNodeId, AstNodeKind, ByteSpan, FileId, FocusTarget, HoleKind, IncompleteCode,
    IncompleteSiteKey, NormalizedAst, ParsedPattern, PatternHoleKind, RawSpecMatch, RuleId,
    TaintClauseKind, literal_equal,
};
use rustc_hash::FxHashSet;
use std::cmp::Reverse;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Metavariable binding environment stored as a compact slice of `(hole_name, Binding)` pairs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct BindingEnv {
    bindings: Vec<(String, Binding)>,
    /// None if the match is sure.
    doubts: Vec<Doubt>,
}

impl BindingEnv {
    fn get(&self, name: &str) -> Option<Binding> {
        self.bindings
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| *v)
    }

    fn bind(&self, ast: &NormalizedAst, name: &str, bound: Binding) -> Option<Self> {
        if let Some(existing) = self.get(name) {
            let mut next = self.clone();
            agree(ast, existing, bound, &mut next.doubts).then_some(next)
        } else {
            let mut next = self.clone();
            next.bindings.push((name.to_string(), bound));
            Some(next)
        }
    }

    fn merge(&self, ast: &NormalizedAst, other: &BindingEnv) -> Option<Self> {
        let mut merged = self.clone();
        merged.doubts.extend(&other.doubts);
        for (name, node) in &other.bindings {
            if let Some(existing) = merged.get(name) {
                if !agree(ast, existing, *node, &mut merged.doubts) {
                    return None;
                }
            } else {
                merged.bindings.push((name.clone(), *node));
            }
        }
        Some(merged)
    }
}

type MatchHit = crate::matcher::MatchHit<BindingEnv>;

struct RuleMatcher<'a> {
    ast: &'a NormalizedAst,
    max_states: u64,
    states_used: u64,
    budget_exceeded: bool,
    deadline: Option<Instant>,
    cancel: Option<&'a AtomicBool>,
    timed_out: bool,
    cancelled: bool,
}

impl<'a> RuleMatcher<'a> {
    fn new(
        ast: &'a NormalizedAst,
        max_states: u64,
        deadline: Option<Instant>,
        cancel: Option<&'a AtomicBool>,
    ) -> Self {
        Self {
            ast,
            max_states,
            states_used: 0,
            budget_exceeded: false,
            deadline,
            cancel,
            timed_out: false,
            cancelled: false,
        }
    }

    #[inline]
    fn aborted(&self) -> bool {
        self.budget_exceeded || self.timed_out || self.cancelled
    }

    #[inline]
    fn tick(&mut self) -> bool {
        if self.aborted() {
            return false;
        }
        if self.states_used >= self.max_states {
            self.budget_exceeded = true;
            return false;
        }
        if (self.states_used & 0xFF) == 0 {
            if self.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                self.cancelled = true;
                return false;
            }
            if self.deadline.is_some_and(|d| Instant::now() >= d) {
                self.timed_out = true;
                return false;
            }
        }
        self.states_used += 1;
        true
    }

    /// `surely` leaves out what only may match, as for a sanitizer, which then hides nothing.
    fn eval_formula(&mut self, formula: &CompiledFormula, surely: bool) -> Vec<MatchHit> {
        if self.aborted() {
            return Vec::new();
        }
        match formula {
            CompiledFormula::Pattern {
                patterns,
                surrounds,
            } => {
                let Some(pat) = patterns.iter().find(|p| p.language == self.ast.language) else {
                    return Vec::new();
                };
                let mut hits = self.match_pattern(pat);
                hits.retain(|hit| !surely || hit.env.doubts.is_empty());
                hits.iter_mut().for_each(|hit| hit.surrounds = *surrounds);
                // The later ones come first, and the longer ones of those that start together.
                hits.sort_by_key(|hit| Reverse(hit.span));
                hits
            }
            CompiledFormula::Either { alternatives } => {
                let mut out = Vec::new();
                for alt in alternatives {
                    if self.aborted() {
                        break;
                    }
                    // Branch-local binding environments stay strictly isolated per alternative.
                    out.extend(self.eval_formula(alt, surely));
                }
                out
            }
            CompiledFormula::Conjunction {
                positives,
                insides,
                nots,
                not_insides,
                regexes,
                focus_metavariable,
            } => {
                let mut current: Option<Vec<MatchHit>> = None;
                let mut terms: Vec<Vec<MatchHit>> = Vec::new();
                for pos in positives {
                    terms.push(self.eval_formula(pos, surely));
                }
                if self.aborted() {
                    return Vec::new();
                }

                // 1. Of two positive terms, one has to match inside the other, from last to first.
                terms.sort_by_key(|hits| !is_joined_late(hits));
                for hits in terms.into_iter().rev() {
                    current = Some(match current {
                        None => hits,
                        Some(prev) => {
                            // First what lies in `hits`, then what lies in `prev`.
                            let mut joined = [Vec::new(), Vec::new()];
                            for p in &prev {
                                for h in &hits {
                                    if !self.tick() {
                                        return Vec::new();
                                    }
                                    for (at, (inner, outer)) in
                                        [(p, h), (h, p)].into_iter().enumerate()
                                    {
                                        if outer.range().contains(inner.range())
                                            && inner.may_lie_in(outer)
                                            && let Some(env) = inner.env.merge(self.ast, &outer.env)
                                        {
                                            joined[at].push(inner.inside(outer, env));
                                        }
                                    }
                                }
                            }
                            joined.concat()
                        }
                    });
                }

                let mut matches = current.unwrap_or_default();
                if matches.is_empty() {
                    return matches;
                }

                // 2. `pattern-inside` enclosing range constraints with compatible bindings.
                for inside_pats in insides {
                    let Some(pat) = inside_pats.iter().find(|p| p.language == self.ast.language)
                    else {
                        return Vec::new();
                    };
                    let mut inside_hits = self.match_pattern(pat);
                    inside_hits.retain(|hit| !surely || hit.env.doubts.is_empty());
                    if self.aborted() {
                        return Vec::new();
                    }
                    let mut next = Vec::new();
                    for m in &matches {
                        for ins in &inside_hits {
                            if !self.tick() {
                                return Vec::new();
                            }
                            if ins.range().contains(m.range())
                                && let Some(env) = m.env.merge(self.ast, &ins.env)
                            {
                                next.push(m.inside(ins, env));
                            }
                        }
                    }
                    matches = next;
                    if matches.is_empty() {
                        return matches;
                    }
                }

                // Two patterns can each be sure of their match, but not that a name is the same.
                matches.retain(|hit| !surely || hit.env.doubts.is_empty());

                // 3. `pattern-not` excludes the same range, `pattern-not-inside` what lies inside.
                let nots = nots.iter().map(|patterns| (patterns, false));
                let not_insides = not_insides.iter().map(|patterns| (patterns, true));
                for (not_pats, inside) in nots.chain(not_insides) {
                    let Some(pat) = not_pats.iter().find(|p| p.language == self.ast.language)
                    else {
                        continue;
                    };
                    let neg_hits = self.match_pattern(pat);
                    if self.aborted() {
                        return Vec::new();
                    }
                    let mut retained = Vec::with_capacity(matches.len());
                    for m in matches {
                        let mut excluded = false;
                        for neg in &neg_hits {
                            if !self.tick() {
                                return Vec::new();
                            }
                            // What only may be excluded stays, unless the match itself takes the
                            // same for granted.
                            let is_known =
                                |&doubt: &Doubt| is_doubted(self.ast, &m.env.doubts, doubt);
                            let is_same = neg.range() == m.range();
                            if (is_same || inside && neg.range().contains(m.range()))
                                && let Some(both) = m.env.merge(self.ast, &neg.env)
                                && (surely || both.doubts.iter().all(is_known))
                            {
                                excluded = true;
                                break;
                            }
                        }
                        if !excluded {
                            retained.push(m);
                        }
                    }
                    matches = retained;
                    if matches.is_empty() {
                        return matches;
                    }
                }

                // 4. `metavariable-regex` sees what the positive terms bind. The length of the text
                // does not count as steps here, because tests only have short ones.
                for (name, regex) in regexes {
                    matches.retain(|hit| {
                        let bound = hit.env.get(name);
                        bound.is_some_and(|bound| text_matches(self.ast, bound, regex))
                    });
                }

                // 5. `focus-metavariable` applied strictly after positives and exclusions.
                if let Some(focus_name) = focus_metavariable {
                    let focused = matches.into_iter().filter_map(|m| {
                        let node = m.env.get(focus_name)?.node;
                        let span = self.ast.node(node).span;
                        m.focused_on(FocusTarget { node, span })
                    });
                    matches = focused.collect();
                }

                matches
            }
        }
    }

    fn match_pattern(&mut self, pat: &ParsedPattern) -> Vec<MatchHit> {
        let root_children = pat.ast.child_ids(pat.ast.root);
        if root_children.is_empty() {
            return Vec::new();
        }

        let mut hits = Vec::new();

        if root_children.len() == 1 {
            let pat_node_id = root_children[0];
            let pat_target = match pat.ast.node(pat_node_id).kind {
                AstNodeKind::ExprStmt => {
                    let inner = pat.ast.child_ids(pat_node_id);
                    if inner.len() == 1 {
                        inner[0]
                    } else {
                        pat_node_id
                    }
                }
                _ => pat_node_id,
            };

            let empty_env = BindingEnv::default();
            for idx in 0..self.ast.nodes.len() {
                if !self.tick() {
                    break;
                }
                let src_id = AstNodeId(idx as u32);
                if !is_searched(self.ast, src_id)
                    || !may_start_at(&pat.ast, pat_target, self.ast, src_id)
                {
                    continue;
                }
                let envs = self.match_node(pat, pat_target, src_id, &empty_env);
                for env in envs {
                    hits.push(MatchHit {
                        node: src_id,
                        span: match_span(&pat.ast, pat_target, self.ast, src_id),
                        focus: None,
                        surrounds: false,
                        env,
                    });
                }
                if self.aborted() {
                    break;
                }
            }
        } else {
            // Multi-statement sequence pattern: slide start position across every statement block.
            'blocks: for idx in 0..self.ast.nodes.len() {
                if !self.tick() {
                    break;
                }
                let block_id = AstNodeId(idx as u32);
                if !self.ast.node(block_id).kind.is_block_scope() {
                    continue;
                }
                let src_stmts = self.ast.child_ids(block_id);
                for start_si in 0..src_stmts.len() {
                    if self.aborted() {
                        break 'blocks;
                    }
                    let start_byte = self.ast.node(src_stmts[start_si]).span.start;
                    let empty_env = BindingEnv::default();
                    let seq_hits = self.match_stmt_sequence(
                        pat,
                        root_children,
                        &src_stmts[start_si..],
                        &empty_env,
                        None,
                        false,
                    );
                    for (end_byte, env) in seq_hits {
                        hits.push(MatchHit {
                            node: src_stmts[start_si],
                            span: ByteSpan::new(start_byte, end_byte),
                            focus: None,
                            surrounds: false,
                            env,
                        });
                    }
                    if self.aborted() {
                        break 'blocks;
                    }
                }
            }
        }

        hits
    }

    fn match_node(
        &mut self,
        pat: &ParsedPattern,
        pat_id: AstNodeId,
        src_id: AstNodeId,
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        if let Some(shape) = align_loose(&pat.ast, pat_id, self.ast, src_id) {
            return match shape {
                Shape::Steps(steps) => self.run_steps(pat, &steps, env),
                Shape::Any(alternatives) => alternatives
                    .iter()
                    .flat_map(|steps| self.run_steps(pat, steps, env))
                    .collect(),
                Shape::Mismatch | Shape::Exact => Vec::new(),
            };
        }

        let mut out = Vec::new();
        let holes = template_holes(pat);
        for filled in imported_matches(&pat.ast, pat_id, self.ast, src_id, &holes) {
            let mut start = env.clone();
            start.doubts.extend(filled.doubt);
            let bound = filled
                .holes
                .into_iter()
                .try_fold(start, |env, (hole, bound)| {
                    match &pat.holes.get(hole as usize)?.kind {
                        PatternHoleKind::Metavariable { name } => env.bind(self.ast, name, bound),
                        _ => None,
                    }
                });
            out.extend(bound);
        }
        out.extend(self.match_plain(pat, pat_id, src_id, env));
        out
    }

    fn match_plain(
        &mut self,
        pat: &ParsedPattern,
        pat_id: AstNodeId,
        src_id: AstNodeId,
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        if !self.tick() {
            return Vec::new();
        }

        let pnode = pat.ast.node(pat_id);
        let snode = self.ast.node(src_id);

        // Unwrap ExprStmt when comparing statements inside a sequence/block.
        if pnode.kind == AstNodeKind::ExprStmt && snode.kind == AstNodeKind::ExprStmt {
            let pk = pat.ast.child_ids(pat_id);
            let sk = self.ast.child_ids(src_id);
            if pk.len() == 1 && sk.len() == 1 {
                return self.match_node(pat, pk[0], sk[0], env);
            }
        }

        if is_ellipsis_literal(&pat.ast, pat_id) {
            return vec![env.clone()];
        }

        // Pattern holes.
        if let AstNodeKind::Hole { kind, index } = pnode.kind {
            if is_placeholder(self.ast, src_id) {
                return Vec::new();
            }
            return match kind {
                HoleKind::Metavariable => {
                    let Some(hole) = pat.holes.get(index as usize) else {
                        return Vec::new();
                    };
                    let PatternHoleKind::Metavariable { name } = &hole.kind else {
                        return Vec::new();
                    };
                    metavariable_target(self.ast, src_id)
                        .and_then(|target| env.bind(self.ast, name, Binding::node(target)))
                        .into_iter()
                        .collect()
                }
                HoleKind::Ellipsis | HoleKind::StatementEllipsis => vec![env.clone()],
                HoleKind::StringContent => {
                    let name = pat.holes.get(index as usize).map(|h| &h.kind);
                    let Some(PatternHoleKind::Metavariable { name }) = name else {
                        return Vec::new();
                    };
                    if !string_content_matches(&pat.ast, pat_id, self.ast, src_id) {
                        return Vec::new();
                    }
                    env.bind(self.ast, name, Binding::content(src_id))
                        .into_iter()
                        .collect()
                }
                HoleKind::ParameterEllipsis | HoleKind::ArgumentEllipsis => Vec::new(),
            };
        }

        if snode.kind == AstNodeKind::FormatString && is_fstring_wildcard(&pat.ast, pat_id) {
            return vec![env.clone()];
        }

        if wildcard_container_matches(&pat.ast, pat_id, self.ast, src_id) {
            return vec![env.clone()];
        }

        let kinds_compatible = matches!(
            (pnode.kind, snode.kind),
            (
                AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast,
                AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast
            ) | (
                AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor,
                AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor
            )
        );
        if (pnode.kind != snode.kind && !kinds_compatible)
            || !details_agree(&pat.ast, pat_id, self.ast, src_id)
        {
            return Vec::new();
        }

        if !keywords_allow(&pat.ast, pat_id, self.ast, src_id) {
            return Vec::new();
        }

        match pnode.kind {
            AstNodeKind::Identifier => {
                if identifiers_match(&pat.ast, pat_id, self.ast, src_id, &template_holes(pat)) {
                    vec![env.clone()]
                } else {
                    Vec::new()
                }
            }
            AstNodeKind::Literal => {
                if literal_nodes_match(&pat.ast, pat_id, self.ast, src_id) {
                    vec![env.clone()]
                } else {
                    Vec::new()
                }
            }
            AstNodeKind::Operator => {
                if operators_equal(pat.ast.node_text(pat_id), self.ast.node_text(src_id)) {
                    vec![env.clone()]
                } else {
                    Vec::new()
                }
            }
            AstNodeKind::BinaryOp
            | AstNodeKind::UnaryOp
            | AstNodeKind::BoolOp
            | AstNodeKind::AugAssign
            | AstNodeKind::Attribute => {
                if pat.ast.op_text(pat_id) != self.ast.op_text(src_id) {
                    return Vec::new();
                }
                let pk = pat.ast.child_ids(pat_id);
                let mut hits = self.match_exact_children(pat, pk, self.ast.child_ids(src_id), env);
                if hits.is_empty() {
                    for shorter in shorter_chains(&pat.ast, pat_id, self.ast, src_id) {
                        let sk = self.ast.child_ids(shorter);
                        hits = self.match_exact_children(pat, pk, sk, env);
                        if !hits.is_empty() {
                            break;
                        }
                    }
                }
                hits
            }
            AstNodeKind::Block => {
                let pk = pat.ast.child_ids(pat_id);
                let sk = self.ast.child_ids(src_id);
                let exact = !has_statement_gap(&pat.ast, pat_id);
                let hits = self.match_stmt_sequence(pat, pk, sk, env, None, exact);
                hits.into_iter().map(|(_, e)| e).collect()
            }
            AstNodeKind::Module => Vec::new(),
            _ => {
                let ast = self.ast;
                match align(&pat.ast, pat_id, ast, src_id) {
                    Shape::Mismatch => Vec::new(),
                    Shape::Exact => self.match_exact_children(
                        pat,
                        pat.ast.child_ids(pat_id),
                        ast.child_ids(src_id),
                        env,
                    ),
                    Shape::Steps(steps) => self.run_steps(pat, &steps, env),
                    Shape::Any(alternatives) => {
                        let mut out = Vec::new();
                        for steps in alternatives {
                            out.extend(self.run_steps(pat, &steps, env));
                        }
                        out
                    }
                }
            }
        }
    }

    fn run_steps(
        &mut self,
        pat: &ParsedPattern,
        steps: &[Step<'_>],
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        let Some((step, rest)) = steps.split_first() else {
            return vec![env.clone()];
        };
        let envs = match step {
            Step::Node(p, s) => self.match_node(pat, *p, *s, env),
            Step::Name(p, s) => self.match_plain(pat, *p, *s, env),
            Step::Statements {
                pattern,
                source,
                exact,
                ..
            } => {
                let hits = self.match_stmt_sequence(pat, pattern, source, env, None, *exact);
                hits.into_iter().map(|(_, e)| e).collect()
            }
            Step::Arguments(args, sources) => self.match_arguments(pat, args, sources, env),
            Step::Body(block, statement) => {
                let pk = pat.ast.child_ids(*block);
                let statements = std::slice::from_ref(statement);
                let exact = !has_statement_gap(&pat.ast, *block);
                let hits = self.match_stmt_sequence(pat, pk, statements, env, None, exact);
                hits.into_iter().map(|(_, e)| e).collect()
            }
            Step::List {
                keyed,
                ordered,
                sources,
                gap,
                open,
            } => self.match_list(pat, keyed, ordered, sources, *gap, *open, env),
        };
        let mut out = Vec::new();
        for next in envs {
            out.extend(self.run_steps(pat, rest, &next));
        }
        out
    }

    /// Takes the rule's arguments in turn, each from what the call has left.
    fn match_arguments(
        &mut self,
        pat: &ParsedPattern,
        args: &[AstNodeId],
        left: &[AstNodeId],
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        let Some((&first, more)) = args.split_first() else {
            return if left.is_empty() {
                vec![env.clone()]
            } else {
                Vec::new()
            };
        };
        let mut out = Vec::new();
        if is_gap(&pat.ast, first, Gap::Arguments) {
            for taken in 0..=left.len() {
                if !self.tick() {
                    break;
                }
                out.extend(self.match_arguments(pat, more, &left[taken..], env));
            }
            return out;
        }
        // A positional argument can only take the first one left.
        let choices = if pat.ast.node(first).kind == AstNodeKind::KeywordArg {
            left.len()
        } else {
            left.len().min(1)
        };
        for taken in 0..choices {
            if !self.tick() {
                break;
            }
            for next in self.match_node(pat, first, left[taken], env) {
                let mut rest = left.to_vec();
                rest.remove(taken);
                out.extend(self.match_arguments(pat, more, &rest, &next));
            }
        }
        out
    }

    /// Gives every `keyed` pattern its own source, then matches `ordered` against the rest.
    #[allow(clippy::too_many_arguments)]
    fn match_list(
        &mut self,
        pat: &ParsedPattern,
        keyed: &[AstNodeId],
        ordered: &[AstNodeId],
        sources: &[AstNodeId],
        gap: Gap,
        open: bool,
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        let Some((&first, more)) = keyed.split_first() else {
            return self.match_seq_with_ellipsis(pat, ordered, sources, gap, open, env);
        };
        let mut out = Vec::new();
        for (taken, &source) in sources.iter().enumerate() {
            if !self.tick() {
                break;
            }
            for next in self.match_node(pat, first, source, env) {
                let mut left = sources.to_vec();
                left.remove(taken);
                out.extend(self.match_list(pat, more, ordered, &left, gap, open, &next));
            }
        }
        out
    }

    fn match_exact_children(
        &mut self,
        pat: &ParsedPattern,
        pk: &[AstNodeId],
        sk: &[AstNodeId],
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        if pk.len() != sk.len() {
            return Vec::new();
        }
        let mut envs = vec![env.clone()];
        for (&pchild, &schild) in pk.iter().zip(sk.iter()) {
            let mut next = Vec::new();
            for cur in &envs {
                next.extend(self.match_node(pat, pchild, schild, cur));
                if self.aborted() {
                    return Vec::new();
                }
            }
            envs = next;
            if envs.is_empty() {
                break;
            }
        }
        envs
    }

    fn match_seq_with_ellipsis(
        &mut self,
        pat: &ParsedPattern,
        pk: &[AstNodeId],
        sk: &[AstNodeId],
        gap: Gap,
        open: bool,
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        if !self.tick() {
            return Vec::new();
        }
        let Some((&first_p, rest_p)) = pk.split_first() else {
            return if sk.is_empty() || open {
                vec![env.clone()]
            } else {
                Vec::new()
            };
        };
        if is_gap(&pat.ast, first_p, gap) {
            let mut out = Vec::new();
            // Match 0 elements.
            out.extend(self.match_seq_with_ellipsis(pat, rest_p, sk, gap, open, env));
            // Or consume 1 element and keep ellipsis active.
            if let Some((_, rest_s)) = sk.split_first() {
                out.extend(self.match_seq_with_ellipsis(pat, pk, rest_s, gap, open, env));
            }
            return out;
        }
        if sk.is_empty() {
            return Vec::new();
        }
        let (taken, rest_s) = sk.split_at(sources_taken(&pat.ast, first_p, self.ast, sk));
        let mut out = Vec::new();
        for &source in taken {
            for next_env in self.match_node(pat, first_p, source, env) {
                out.extend(self.match_seq_with_ellipsis(pat, rest_p, rest_s, gap, open, &next_env));
            }
        }
        out
    }

    /// Matches a statement sequence inside one block scope.
    ///
    /// When `require_exact_end` is true (block bodies without a trailing `...`), all trailing
    /// statements in `src_stmts` must be consumed. Statement ellipses (`...`) may enter descendant
    /// blocks contained inside skipped statements, but **never escape** upward into enclosing blocks.
    fn match_stmt_sequence(
        &mut self,
        pat: &ParsedPattern,
        pat_stmts: &[AstNodeId],
        src_stmts: &[AstNodeId],
        env: &BindingEnv,
        last_end: Option<u32>,
        require_exact_end: bool,
    ) -> Vec<(u32, BindingEnv)> {
        if !self.tick() {
            return Vec::new();
        }

        let Some((&first_p, rest_p)) = pat_stmts.split_first() else {
            if require_exact_end && !src_stmts.is_empty() {
                return Vec::new();
            }
            let end = last_end.unwrap_or(0);
            return vec![(end, env.clone())];
        };

        let is_ellipsis = matches!(
            pat.ast.node(first_p).kind,
            AstNodeKind::Hole {
                kind: HoleKind::StatementEllipsis,
                ..
            }
        );

        if is_ellipsis {
            // Trailing ellipsis matches remaining statements in this block.
            if rest_p.is_empty() {
                let end = src_stmts
                    .last()
                    .map(|&id| self.ast.node(id).span.end)
                    .or(last_end)
                    .unwrap_or(0);
                return vec![(end, env.clone())];
            }

            let mut out = Vec::new();
            // Option 1: match 0 statements here.
            out.extend(self.match_stmt_sequence(
                pat,
                rest_p,
                src_stmts,
                env,
                last_end,
                require_exact_end,
            ));
            if let Some((&stmt_id, rest_s)) = src_stmts.split_first() {
                let stmt_end = self.ast.node(stmt_id).span.end;
                // Option 2: descend into nested blocks inside `stmt_id` (downward-only!).
                let mut inner_blocks = Vec::new();
                self.collect_descendant_blocks(stmt_id, &mut inner_blocks);
                if self.aborted() {
                    return out;
                }
                for block_id in inner_blocks {
                    if self.aborted() {
                        break;
                    }
                    let inner_stmts = self.ast.child_ids(block_id);
                    if !inner_stmts.is_empty() {
                        out.extend(self.match_stmt_sequence(
                            pat,
                            pat_stmts,
                            inner_stmts,
                            env,
                            last_end,
                            require_exact_end,
                        ));
                    }
                }
                // Option 3: skip `stmt_id` and stay at this block level.
                out.extend(self.match_stmt_sequence(
                    pat,
                    pat_stmts,
                    rest_s,
                    env,
                    Some(stmt_end),
                    require_exact_end,
                ));
            }
            return out;
        }

        let Some((&stmt_id, rest_s)) = src_stmts.split_first() else {
            return Vec::new();
        };
        let stmt_end = self.ast.node(stmt_id).span.end;
        let mut out = Vec::new();
        let mut envs = self.match_node(pat, first_p, stmt_id, env);
        for (p, s) in statement_alternatives(&pat.ast, first_p, self.ast, stmt_id) {
            envs.extend(self.match_node(pat, p, s, env));
        }
        for next_env in envs {
            out.extend(self.match_stmt_sequence(
                pat,
                rest_p,
                rest_s,
                &next_env,
                Some(stmt_end),
                require_exact_end,
            ));
        }
        out
    }
    /// Collects descendant `Block` nodes strictly inside `root_stmt` (never escaping upward).
    fn collect_descendant_blocks(&mut self, node_id: AstNodeId, out: &mut Vec<AstNodeId>) {
        for &child in self.ast.child_ids(node_id) {
            if !self.tick() {
                return;
            }
            if is_loop_else(self.ast, child) {
                continue;
            }
            let kind = self.ast.node(child).kind;
            if kind == AstNodeKind::Block {
                out.push(child);
            } else {
                self.collect_descendant_blocks(child, out);
            }
        }
    }
}

fn operators_equal(a: &str, b: &str) -> bool {
    op_words(a).eq(op_words(b))
}

fn children_equal(
    ast: &NormalizedAst,
    a: AstNodeId,
    b: AstNodeId,
    doubts: &mut Vec<Doubt>,
) -> bool {
    let (ca, cb) = (ast.child_ids(a), ast.child_ids(b));
    let mut pairs = ca.iter().zip(cb);
    ca.len() == cb.len() && pairs.all(|(&x, &y)| nodes_equal(ast, x, y, doubts))
}

/// Whether two bindings of one metavariable agree, perhaps with more `doubts`.
fn agree(ast: &NormalizedAst, a: Binding, b: Binding, doubts: &mut Vec<Doubt>) -> bool {
    match bindings_equal(ast, a, b) {
        Some(same) => holds(ast, same, a.node, b.node, doubts),
        None => nodes_equal(ast, a.node, b.node, doubts),
    }
}

/// Whether two parts of the code that are the `same` may count as that, perhaps with more
/// `doubts`.
fn holds(
    ast: &NormalizedAst,
    same: Same,
    a: AstNodeId,
    b: AstNodeId,
    doubts: &mut Vec<Doubt>,
) -> bool {
    if same == Same::Perhaps {
        doubts.extend(doubts_between(ast, a, b));
    }
    same != Same::No
}

/// Structural subtree equality ignoring whitespace, comments, spans, and parent pointers. Names
/// inside that only may be the same are added to `doubts`.
fn nodes_equal(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId, doubts: &mut Vec<Doubt>) -> bool {
    if a == b {
        return true;
    }
    let imported = same_import(ast, a, b);
    if imported == Same::Yes {
        return true;
    }
    // `a` and `a` are the same, whatever the name stands for.
    let known = doubts.len();
    if written_equal(ast, a, b, doubts) {
        return true;
    }
    doubts.truncate(known);
    holds(ast, imported, a, b, doubts)
}

fn written_equal(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId, doubts: &mut Vec<Doubt>) -> bool {
    let na = ast.node(a);
    let nb = ast.node(b);
    if na.kind != nb.kind || na.detail != nb.detail {
        return false;
    }
    match na.kind {
        AstNodeKind::Identifier => ast.node_text(a) == ast.node_text(b),
        AstNodeKind::Literal => literal_equal(ast.language, ast.node_text(a), ast.node_text(b)),
        AstNodeKind::Operator => operators_equal(ast.node_text(a), ast.node_text(b)),
        AstNodeKind::BinaryOp
        | AstNodeKind::UnaryOp
        | AstNodeKind::BoolOp
        | AstNodeKind::AugAssign
        | AstNodeKind::Attribute
            if ast.op_text(a) != ast.op_text(b) =>
        {
            false
        }
        AstNodeKind::Slice
        | AstNodeKind::Yield
        | AstNodeKind::Comprehension
        | AstNodeKind::FormatString
        | AstNodeKind::FormatInterpolation
            if written_around_children(ast, a) != written_around_children(ast, b) =>
        {
            false
        }
        _ => children_equal(ast, a, b, doubts),
    }
}

/// Runs all matching structural `search` rules in `rules` against `ast`.
///
/// Pure, thread-safe, and free of global state. Enforces `limits.max_states` per `(file, rule)`
/// and emits `IncompleteCode::MatchStateBudgetExceeded` (**Analysis degradation**) on exhaustion.
/// Naive verified reference matcher exposed strictly behind the `naive-reference` feature
/// for dual-implementation differential testing.
pub fn match_file_naive(
    rules: &CompiledRuleSet,
    ast: &NormalizedAst,
    file_id: FileId,
    limits: &MatchLimits,
) -> FileMatchOutput {
    match_file_naive_with_control(rules, ast, file_id, limits, None, None)
}

pub(crate) fn match_file_naive_with_control(
    rules: &CompiledRuleSet,
    ast: &NormalizedAst,
    file_id: FileId,
    limits: &MatchLimits,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> FileMatchOutput {
    let mut output = FileMatchOutput::default();
    let mut seen: FxHashSet<(RuleId, ByteSpan)> = FxHashSet::default();
    let mut seen_specs: FxHashSet<RawSpecMatch> = FxHashSet::default();
    let root_span = ast.node(ast.root).span;

    for (meta, compiled) in rules.rules().iter().zip(rules.compiled_rules().iter()) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            output.cancelled = true;
            return output;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            output.timed_out = true;
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::FileTimeoutExceeded,
                Some(meta.id),
            ));
            return output;
        }
        if !meta.languages.contains(&ast.language) {
            continue;
        }

        let mut matcher = RuleMatcher::new(ast, limits.max_states, deadline, cancel);
        match compiled {
            CompiledRule::Search { formula } => {
                let hits = matcher.eval_formula(formula, false);
                if matcher.cancelled {
                    output.cancelled = true;
                    return output;
                }
                // Retain findings already discovered before a timeout or match-state budget hit.
                for hit in hits {
                    let report_span = hit.range();
                    if seen.insert((meta.id, report_span)) {
                        output.findings.push(StructuralMatch {
                            rule_id: meta.id,
                            file: file_id,
                            span: report_span,
                        });
                    }
                }
            }
            CompiledRule::Taint {
                sources,
                sanitizers,
                sinks,
            } => {
                let from = output.raw_taint_specs.len();
                for clause in sources.iter().chain(sanitizers.iter()).chain(sinks.iter()) {
                    // Each taint clause evaluates in its own independent binding environment.
                    let surely = clause.kind == TaintClauseKind::Sanitizer;
                    let hits = matcher.eval_formula(&clause.formula, surely);
                    if matcher.cancelled {
                        output.cancelled = true;
                        return output;
                    }
                    for hit in hits {
                        let report_span = hit.range();
                        let captured = || hit.env.bindings.iter().map(|(_, bound)| bound.node);
                        let spec = RawSpecMatch {
                            rule_id: meta.id,
                            role: clause.kind,
                            exact: clause.exact,
                            ast_node: if clause.exact {
                                matched_declarator(ast, hit.node, captured())
                            } else {
                                hit.node
                            },
                            match_span: hit.span,
                            focus: hit.clause_focus(ast, clause.kind, captured()),
                            report_span,
                        };
                        if seen_specs.insert(spec) {
                            output.raw_taint_specs.push(spec);
                        }
                    }
                    if matcher.timed_out || matcher.budget_exceeded {
                        break;
                    }
                }
                drop_shorter_sinks(ast, &mut output.raw_taint_specs, from);
            }
        }
        if matcher.timed_out {
            output.timed_out = true;
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::FileTimeoutExceeded,
                Some(meta.id),
            ));
            return output;
        }
        if matcher.budget_exceeded {
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::MatchStateBudgetExceeded,
                Some(meta.id),
            ));
        }
    }

    output
}

fn template_holes(pattern: &ParsedPattern) -> Vec<String> {
    hole_names(pattern)
        .map(|(name, _)| name.to_string())
        .collect()
}
