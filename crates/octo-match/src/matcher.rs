use crate::compiler::{CompiledFormula, CompiledRule, CompiledRuleSet};
use octo_core::{
    AstNodeId, AstNodeKind, ByteSpan, FileId, HoleKind, IncompleteCode, IncompleteSiteKey,
    NormalizedAst, ParsedPattern, PatternHoleKind, RuleId,
};
use rustc_hash::FxHashSet;

/// Resource limits enforced per `(file, rule)` during structural matching.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MatchLimits {
    /// Maximum backtracking/node-match steps allowed per `(file, rule)`.
    pub max_states: u64,
}

impl Default for MatchLimits {
    fn default() -> Self {
        Self {
            max_states: 200_000,
        }
    }
}

/// Raw structural match emitted by [`match_file`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct StructuralMatch {
    pub rule_id: RuleId,
    pub file: FileId,
    pub span: ByteSpan,
}

/// Result of matching a [`CompiledRuleSet`] against a single file's [`NormalizedAst`].
#[derive(Clone, Debug, Default)]
pub struct FileMatchOutput {
    pub findings: Vec<StructuralMatch>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

/// Metavariable binding environment stored as a compact slice of `(hole_name, AstNodeId)` pairs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct BindingEnv {
    bindings: Vec<(String, AstNodeId)>,
}

impl BindingEnv {
    fn get(&self, name: &str) -> Option<AstNodeId> {
        self.bindings
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| *v)
    }

    fn bind(&self, ast: &NormalizedAst, name: &str, node: AstNodeId) -> Option<Self> {
        if let Some(existing) = self.get(name) {
            if nodes_structurally_equal(ast, existing, node) {
                Some(self.clone())
            } else {
                None
            }
        } else {
            let mut next = self.clone();
            next.bindings.push((name.to_string(), node));
            Some(next)
        }
    }

    fn merge(&self, ast: &NormalizedAst, other: &BindingEnv) -> Option<Self> {
        let mut merged = self.clone();
        for (name, node) in &other.bindings {
            if let Some(existing) = merged.get(name) {
                if !nodes_structurally_equal(ast, existing, *node) {
                    return None;
                }
            } else {
                merged.bindings.push((name.clone(), *node));
            }
        }
        Some(merged)
    }
}

#[derive(Clone, Debug)]
struct MatchHit {
    span: ByteSpan,
    env: BindingEnv,
}

struct RuleMatcher<'a> {
    ast: &'a NormalizedAst,
    max_states: u64,
    states_used: u64,
    budget_exceeded: bool,
}

impl<'a> RuleMatcher<'a> {
    fn new(ast: &'a NormalizedAst, max_states: u64) -> Self {
        Self {
            ast,
            max_states,
            states_used: 0,
            budget_exceeded: false,
        }
    }

    #[inline]
    fn tick(&mut self) -> bool {
        if self.budget_exceeded {
            return false;
        }
        if self.states_used >= self.max_states {
            self.budget_exceeded = true;
            return false;
        }
        self.states_used += 1;
        true
    }

    fn eval_formula(&mut self, formula: &CompiledFormula) -> Vec<MatchHit> {
        if self.budget_exceeded {
            return Vec::new();
        }
        match formula {
            CompiledFormula::Pattern { patterns } => {
                let Some(pat) = patterns.iter().find(|p| p.language == self.ast.language) else {
                    return Vec::new();
                };
                self.match_pattern(pat)
            }
            CompiledFormula::Either { alternatives } => {
                let mut out = Vec::new();
                for alt in alternatives {
                    if self.budget_exceeded {
                        break;
                    }
                    // Branch-local binding environments stay strictly isolated per alternative.
                    out.extend(self.eval_formula(alt));
                }
                out
            }
            CompiledFormula::Conjunction {
                positives,
                insides,
                nots,
                focus_metavariable,
            } => {
                let mut current: Option<Vec<MatchHit>> = None;

                // 1. Positive terms joined by exact span equality and compatible bindings.
                for pos in positives {
                    let hits = self.eval_formula(pos);
                    if self.budget_exceeded {
                        return Vec::new();
                    }
                    current = Some(match current {
                        None => hits,
                        Some(prev) => {
                            let mut joined = Vec::new();
                            for p in &prev {
                                for h in &hits {
                                    if p.span == h.span
                                        && let Some(env) = p.env.merge(self.ast, &h.env)
                                    {
                                        joined.push(MatchHit { span: p.span, env });
                                    }
                                }
                            }
                            joined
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
                    let inside_hits = self.match_pattern(pat);
                    if self.budget_exceeded {
                        return Vec::new();
                    }
                    let mut next = Vec::new();
                    for m in &matches {
                        for ins in &inside_hits {
                            if ins.span.start <= m.span.start
                                && m.span.end <= ins.span.end
                                && let Some(env) = m.env.merge(self.ast, &ins.env)
                            {
                                next.push(MatchHit { span: m.span, env });
                            }
                        }
                    }
                    matches = next;
                    if matches.is_empty() {
                        return matches;
                    }
                }

                // 3. `pattern-not` exact-range exclusions (NOT containing exclusions!).
                for not_pats in nots {
                    let Some(pat) = not_pats.iter().find(|p| p.language == self.ast.language)
                    else {
                        continue;
                    };
                    let neg_hits = self.match_pattern(pat);
                    if self.budget_exceeded {
                        return Vec::new();
                    }
                    matches.retain(|m| {
                        !neg_hits.iter().any(|neg| {
                            neg.span == m.span && m.env.merge(self.ast, &neg.env).is_some()
                        })
                    });
                    if matches.is_empty() {
                        return matches;
                    }
                }

                // 4. `focus-metavariable` applied strictly after positives and exclusions.
                if let Some(focus_name) = focus_metavariable {
                    let mut focused = Vec::with_capacity(matches.len());
                    for m in matches {
                        if let Some(target_id) = m.env.get(focus_name) {
                            focused.push(MatchHit {
                                span: self.ast.node(target_id).span,
                                env: m.env,
                            });
                        }
                    }
                    matches = focused;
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
                    return Vec::new();
                }
                let src_id = AstNodeId(idx as u32);
                let src_kind = self.ast.node(src_id).kind;
                // Do not match unwrapped expression patterns against statement wrappers or module roots.
                if matches!(src_kind, AstNodeKind::Module | AstNodeKind::Block) {
                    continue;
                }
                let envs = self.match_node(pat, pat_target, src_id, &empty_env);
                for env in envs {
                    hits.push(MatchHit {
                        span: self.ast.node(src_id).span,
                        env,
                    });
                }
            }
        } else {
            // Multi-statement sequence pattern: slide start position across every statement block.
            for idx in 0..self.ast.nodes.len() {
                if !self.tick() {
                    return Vec::new();
                }
                let block_id = AstNodeId(idx as u32);
                if !self.ast.node(block_id).kind.is_block_scope() {
                    continue;
                }
                let src_stmts = self.ast.child_ids(block_id);
                for start_si in 0..src_stmts.len() {
                    if self.budget_exceeded {
                        return Vec::new();
                    }
                    let start_byte = self.ast.node(src_stmts[start_si]).span.start;
                    let empty_env = BindingEnv::default();
                    let seq_hits = self.match_stmt_sequence(
                        pat,
                        root_children,
                        0,
                        src_stmts,
                        start_si,
                        &empty_env,
                        None,
                    );
                    for (end_byte, env) in seq_hits {
                        hits.push(MatchHit {
                            span: ByteSpan::new(start_byte, end_byte),
                            env,
                        });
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

        // Pattern holes.
        if let AstNodeKind::Hole { kind, index } = pnode.kind {
            return match kind {
                HoleKind::Metavariable => {
                    let Some(hole) = pat.holes.get(index as usize) else {
                        return Vec::new();
                    };
                    let PatternHoleKind::Metavariable { name } = &hole.kind else {
                        return Vec::new();
                    };
                    // Never bind a metavariable directly to an ExprStmt wrapper when an inner expression exists.
                    let bind_target = if snode.kind == AstNodeKind::ExprStmt {
                        let sk = self.ast.child_ids(src_id);
                        if sk.len() == 1 { sk[0] } else { src_id }
                    } else {
                        src_id
                    };
                    env.bind(self.ast, name, bind_target).into_iter().collect()
                }
                HoleKind::Ellipsis => vec![env.clone()],
                HoleKind::StatementEllipsis
                | HoleKind::ParameterEllipsis
                | HoleKind::ArgumentEllipsis => Vec::new(),
            };
        }

        if pnode.kind != snode.kind {
            return Vec::new();
        }

        match pnode.kind {
            AstNodeKind::Identifier => {
                if pat.ast.node_text(pat_id) == self.ast.node_text(src_id) {
                    vec![env.clone()]
                } else {
                    Vec::new()
                }
            }
            AstNodeKind::Literal => {
                if pnode.detail == snode.detail
                    && pat.ast.node_text(pat_id).trim() == self.ast.node_text(src_id).trim()
                {
                    vec![env.clone()]
                } else {
                    Vec::new()
                }
            }
            AstNodeKind::BinaryOp
            | AstNodeKind::UnaryOp
            | AstNodeKind::BoolOp
            | AstNodeKind::Compare
            | AstNodeKind::AugAssign => {
                if pat.ast.op_text(pat_id) != self.ast.op_text(src_id) {
                    return Vec::new();
                }
                self.match_exact_children(
                    pat,
                    pat.ast.child_ids(pat_id),
                    self.ast.child_ids(src_id),
                    env,
                )
            }
            AstNodeKind::Call => {
                let pk = pat.ast.child_ids(pat_id);
                let sk = self.ast.child_ids(src_id);
                if pk.is_empty() || sk.is_empty() {
                    return Vec::new();
                }
                let callee_envs = self.match_node(pat, pk[0], sk[0], env);
                let mut out = Vec::new();
                for cenv in callee_envs {
                    out.extend(self.match_seq_with_ellipsis(
                        pat,
                        &pk[1..],
                        0,
                        &sk[1..],
                        0,
                        HoleKind::ArgumentEllipsis,
                        &cenv,
                    ));
                }
                out
            }
            AstNodeKind::Parameters => {
                let pk = pat.ast.child_ids(pat_id);
                let sk = self.ast.child_ids(src_id);
                self.match_seq_with_ellipsis(pat, pk, 0, sk, 0, HoleKind::ParameterEllipsis, env)
            }
            AstNodeKind::Block => {
                let pk = pat.ast.child_ids(pat_id);
                let sk = self.ast.child_ids(src_id);
                let hits = self.match_stmt_sequence(pat, pk, 0, sk, 0, env, None);
                hits.into_iter().map(|(_, e)| e).collect()
            }
            AstNodeKind::Loop | AstNodeKind::Else => {
                if pnode.detail != snode.detail {
                    return Vec::new();
                }
                self.match_exact_children(
                    pat,
                    pat.ast.child_ids(pat_id),
                    self.ast.child_ids(src_id),
                    env,
                )
            }
            AstNodeKind::Module => Vec::new(),
            _ => self.match_exact_children(
                pat,
                pat.ast.child_ids(pat_id),
                self.ast.child_ids(src_id),
                env,
            ),
        }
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
                if self.budget_exceeded {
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

    #[allow(clippy::too_many_arguments)]
    fn match_seq_with_ellipsis(
        &mut self,
        pat: &ParsedPattern,
        pk: &[AstNodeId],
        pi: usize,
        sk: &[AstNodeId],
        si: usize,
        ellipsis_kind: HoleKind,
        env: &BindingEnv,
    ) -> Vec<BindingEnv> {
        if !self.tick() {
            return Vec::new();
        }
        if pi == pk.len() {
            return if si == sk.len() {
                vec![env.clone()]
            } else {
                Vec::new()
            };
        }
        let pkind = pat.ast.node(pk[pi]).kind;
        if matches!(pkind, AstNodeKind::Hole { kind, .. } if kind == ellipsis_kind) {
            let mut out = Vec::new();
            // Match 0 elements.
            out.extend(self.match_seq_with_ellipsis(pat, pk, pi + 1, sk, si, ellipsis_kind, env));
            // Or consume 1 element and keep ellipsis active.
            if si < sk.len() {
                out.extend(self.match_seq_with_ellipsis(
                    pat,
                    pk,
                    pi,
                    sk,
                    si + 1,
                    ellipsis_kind,
                    env,
                ));
            }
            return out;
        }
        if si == sk.len() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for next_env in self.match_node(pat, pk[pi], sk[si], env) {
            out.extend(self.match_seq_with_ellipsis(
                pat,
                pk,
                pi + 1,
                sk,
                si + 1,
                ellipsis_kind,
                &next_env,
            ));
        }
        out
    }

    /// Matches a statement sequence inside one block scope.
    ///
    /// Statement ellipses (`...`) may enter descendant blocks contained inside skipped
    /// statements, but **never escape** upward into enclosing blocks.
    #[allow(clippy::too_many_arguments)]
    fn match_stmt_sequence(
        &mut self,
        pat: &ParsedPattern,
        pat_stmts: &[AstNodeId],
        pi: usize,
        src_stmts: &[AstNodeId],
        si: usize,
        env: &BindingEnv,
        last_end: Option<u32>,
    ) -> Vec<(u32, BindingEnv)> {
        if !self.tick() {
            return Vec::new();
        }

        if pi == pat_stmts.len() {
            let end = last_end.unwrap_or(0);
            return vec![(end, env.clone())];
        }

        let is_ellipsis = matches!(
            pat.ast.node(pat_stmts[pi]).kind,
            AstNodeKind::Hole {
                kind: HoleKind::StatementEllipsis,
                ..
            }
        );

        if is_ellipsis {
            // Trailing ellipsis matches remaining statements in this block.
            if pi + 1 == pat_stmts.len() {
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
                pat_stmts,
                pi + 1,
                src_stmts,
                si,
                env,
                last_end,
            ));
            if si < src_stmts.len() {
                let stmt_id = src_stmts[si];
                let stmt_end = self.ast.node(stmt_id).span.end;
                // Option 2: descend into nested blocks inside `stmt_id` (downward-only!).
                let mut inner_blocks = Vec::new();
                collect_descendant_blocks(self.ast, stmt_id, &mut inner_blocks);
                for block_id in inner_blocks {
                    if self.budget_exceeded {
                        return Vec::new();
                    }
                    let inner_stmts = self.ast.child_ids(block_id);
                    if !inner_stmts.is_empty() {
                        out.extend(self.match_stmt_sequence(
                            pat,
                            pat_stmts,
                            pi,
                            inner_stmts,
                            0,
                            env,
                            last_end,
                        ));
                    }
                }
                // Option 3: skip `stmt_id` and stay at this block level.
                out.extend(self.match_stmt_sequence(
                    pat,
                    pat_stmts,
                    pi,
                    src_stmts,
                    si + 1,
                    env,
                    Some(stmt_end),
                ));
            }
            return out;
        }

        if si == src_stmts.len() {
            return Vec::new();
        }

        let stmt_id = src_stmts[si];
        let stmt_end = self.ast.node(stmt_id).span.end;
        let mut out = Vec::new();
        for next_env in self.match_node(pat, pat_stmts[pi], stmt_id, env) {
            out.extend(self.match_stmt_sequence(
                pat,
                pat_stmts,
                pi + 1,
                src_stmts,
                si + 1,
                &next_env,
                Some(stmt_end),
            ));
        }
        out
    }
}

/// Collects descendant `Block` nodes strictly inside `root_stmt` (never escaping upward).
fn collect_descendant_blocks(ast: &NormalizedAst, node_id: AstNodeId, out: &mut Vec<AstNodeId>) {
    for &child in ast.child_ids(node_id) {
        let kind = ast.node(child).kind;
        if kind == AstNodeKind::Block {
            out.push(child);
        } else {
            collect_descendant_blocks(ast, child, out);
        }
    }
}

/// Structural subtree equality ignoring whitespace, comments, spans, and parent pointers.
fn nodes_structurally_equal(ast: &NormalizedAst, a: AstNodeId, b: AstNodeId) -> bool {
    if a == b {
        return true;
    }
    let na = ast.node(a);
    let nb = ast.node(b);
    if na.kind != nb.kind || na.detail != nb.detail {
        return false;
    }
    match na.kind {
        AstNodeKind::Identifier => ast.node_text(a) == ast.node_text(b),
        AstNodeKind::Literal => ast.node_text(a).trim() == ast.node_text(b).trim(),
        AstNodeKind::BinaryOp
        | AstNodeKind::UnaryOp
        | AstNodeKind::BoolOp
        | AstNodeKind::Compare
        | AstNodeKind::AugAssign => {
            if ast.op_text(a) != ast.op_text(b) {
                return false;
            }
            let ca = ast.child_ids(a);
            let cb = ast.child_ids(b);
            ca.len() == cb.len()
                && ca
                    .iter()
                    .zip(cb.iter())
                    .all(|(&x, &y)| nodes_structurally_equal(ast, x, y))
        }
        _ => {
            let ca = ast.child_ids(a);
            let cb = ast.child_ids(b);
            ca.len() == cb.len()
                && ca
                    .iter()
                    .zip(cb.iter())
                    .all(|(&x, &y)| nodes_structurally_equal(ast, x, y))
        }
    }
}

/// Runs all matching structural `search` rules in `rules` against `ast`.
///
/// Pure, thread-safe, and free of global state. Enforces `limits.max_states` per `(file, rule)`
/// and emits `IncompleteCode::MatchStateBudgetExceeded` (**Analysis degradation**) on exhaustion.
pub fn match_file(
    rules: &CompiledRuleSet,
    ast: &NormalizedAst,
    file_id: FileId,
    limits: &MatchLimits,
) -> FileMatchOutput {
    let mut output = FileMatchOutput::default();
    let mut seen: FxHashSet<(RuleId, ByteSpan)> = FxHashSet::default();
    let root_span = ast.node(ast.root).span;

    for (meta, compiled) in rules.rules().iter().zip(rules.compiled_rules().iter()) {
        if !meta.languages.contains(&ast.language) {
            continue;
        }
        let CompiledRule::Search { formula } = compiled else {
            // Taint rules are validated at compile time and executed once `octo-taint` lands.
            continue;
        };

        let mut matcher = RuleMatcher::new(ast, limits.max_states);
        let hits = matcher.eval_formula(formula);
        if matcher.budget_exceeded {
            output.incomplete.push(IncompleteSiteKey::new(
                file_id,
                root_span,
                IncompleteCode::MatchStateBudgetExceeded,
                Some(meta.id),
            ));
            continue;
        }

        for hit in hits {
            if seen.insert((meta.id, hit.span)) {
                output.findings.push(StructuralMatch {
                    rule_id: meta.id,
                    file: file_id,
                    span: hit.span,
                });
            }
        }
    }

    output
}
