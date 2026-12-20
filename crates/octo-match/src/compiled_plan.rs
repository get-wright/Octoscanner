use crate::compiler::{CompiledFormula, CompiledRule, CompiledRuleMeta};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, HoleKind, LanguageId, NormalizedAst, ParsedPattern,
    PatternHoleKind, TaintClauseKind,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// Dense identifier for a deduplicated compiled pattern clause across all rules.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub(crate) struct PatternId(pub(crate) u32);

/// Reference from a formula node to a deduplicated [`CompiledPattern`],
/// carrying a remap from the pattern's canonical slots to the enclosing formula's slots.
#[derive(Clone, Debug)]
pub(crate) struct PatternRef {
    pub(crate) language: LanguageId,
    pub(crate) pattern_id: PatternId,
    /// `slot_map[canon_slot] = enclosing_formula_slot`.
    pub(crate) slot_map: Vec<u16>,
}

/// Compiled formula referencing deduplicated [`PatternId`]s and numeric formula-local slots.
#[derive(Clone, Debug)]
pub(crate) enum CompiledFormulaPlan {
    Pattern {
        slot_count: u16,
        patterns: Vec<PatternRef>,
    },
    Either {
        slot_count: u16,
        alternatives: Vec<(CompiledFormulaPlan, Vec<u16>)>,
    },
    Conjunction {
        slot_count: u16,
        positives: Vec<(CompiledFormulaPlan, Vec<u16>)>,
        insides: Vec<Vec<PatternRef>>,
        nots: Vec<Vec<PatternRef>>,
        focus_slot: Option<u16>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledTaintClausePlan {
    pub(crate) kind: TaintClauseKind,
    pub(crate) exact: bool,
    pub(crate) formula: CompiledFormulaPlan,
}

#[derive(Clone, Debug)]
pub(crate) enum CompiledRulePlan {
    Search {
        formula: CompiledFormulaPlan,
    },
    Taint {
        sources: Vec<CompiledTaintClausePlan>,
        sanitizers: Vec<CompiledTaintClausePlan>,
        sinks: Vec<CompiledTaintClausePlan>,
    },
}

/// Conservative callee discrimination key for `Call` patterns.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum CalleeBucket {
    /// `obj.attr(...)` where both `obj` and `attr` are concrete identifiers.
    Qualified(u16),
    /// `<expr>.attr(...)` where `attr` is a concrete identifier.
    Attr(u16),
    /// `ident(...)` where `ident` is a concrete identifier.
    Ident(u16),
    /// Arbitrary callee (e.g., `$FN(...)` or `get_fn()(...)`).
    Any,
}

/// Conservative single-node dispatch key for root/callee/keyword index lookup.
#[derive(Clone, Debug)]
pub(crate) enum DispatchSpec {
    SingleNode {
        root_kind: Option<AstNodeKind>,
        kind_bucket: Option<u16>,
        callee: Option<CalleeBucket>,
        min_args: usize,
        has_arg_ellipsis: bool,
        required_keywords: Vec<u32>,
        root_ident: Option<u32>,
        root_op: Option<String>,
    },
    MultiStmt {
        first_stmt_kind: Option<AstNodeKind>,
    },
}

/// Compact bitset stored inline when the compiled rule set references ≤ 64 distinct mandatory tokens.
#[derive(Clone, Debug)]
pub(crate) enum TokenMask {
    Inline(u64),
    Heap(Vec<u64>),
}

impl TokenMask {
    fn from_ids(ids: &[u32], word_count: usize) -> Self {
        if word_count <= 1 {
            let mut bits = 0u64;
            for &id in ids {
                bits |= 1u64 << (id as usize);
            }
            Self::Inline(bits)
        } else {
            let mut words = vec![0u64; word_count];
            for &id in ids {
                let w = (id as usize) / 64;
                let b = (id as usize) % 64;
                words[w] |= 1u64 << b;
            }
            Self::Heap(words)
        }
    }

    #[inline]
    pub(crate) fn is_subset_of(&self, present: &TokenBits) -> bool {
        match (self, present) {
            (Self::Inline(req), TokenBits::Inline(have)) => (req & have) == *req,
            (Self::Heap(req), TokenBits::Heap(have)) => {
                req.iter().zip(have.iter()).all(|(&r, &h)| (r & h) == r)
            }
            _ => true,
        }
    }
}

/// Per-file present mandatory token bits matching [`TokenMask`] layout.
#[derive(Clone, Debug)]
pub(crate) enum TokenBits {
    Inline(u64),
    Heap(Vec<u64>),
}

impl TokenBits {
    pub(crate) fn new(word_count: usize) -> Self {
        if word_count <= 1 {
            Self::Inline(0)
        } else {
            Self::Heap(vec![0u64; word_count])
        }
    }

    #[inline]
    pub(crate) fn set(&mut self, token_id: u32) {
        match self {
            Self::Inline(bits) => *bits |= 1u64 << (token_id as usize),
            Self::Heap(words) => {
                let w = (token_id as usize) / 64;
                let b = (token_id as usize) % 64;
                words[w] |= 1u64 << b;
            }
        }
    }
}

/// Immutable compiled plan for a single deduplicated structural pattern clause.
#[derive(Clone, Debug)]
pub(crate) struct CompiledPattern {
    pub(crate) ast: NormalizedAst,
    /// Maps `hole.index` -> canonical slot index (`u16::MAX` for non-metavariable holes).
    pub(crate) hole_to_slot: Vec<u16>,
    pub(crate) slot_count: u16,
    pub(crate) root_children: Vec<AstNodeId>,
    /// Unwrapped single-node pattern target when `root_children.len() == 1`.
    pub(crate) single_target: Option<AstNodeId>,
    /// For multi-statement patterns: `trailing_all_ellipsis[i]` is true iff all statements in
    /// `root_children[i..]` are `HoleKind::StatementEllipsis`.
    #[allow(dead_code)]
    pub(crate) trailing_all_ellipsis: Vec<bool>,
    /// Conservative bitmask of required `AstNodeKind`s outside holes (excluding `Module`/`ExprStmt`).
    pub(crate) required_kinds: u64,
    /// Conservative bitset of required identifier tokens outside holes.
    pub(crate) required_tokens: TokenMask,
    /// Root/callee/keyword discrimination dispatch metadata.
    pub(crate) dispatch: DispatchSpec,
}

/// Node descriptor used strictly for exact structural deduplication across rules.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum CanonicalNode {
    Hole(HoleKind, Option<u16>),
    Node {
        kind: AstNodeKind,
        detail: AstNodeDetail,
        text: Option<String>,
        op: Option<String>,
        children_start: u32,
        children_len: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct CanonicalPatternKey {
    language: LanguageId,
    root_children: Vec<u32>,
    nodes: Vec<CanonicalNode>,
    children: Vec<u32>,
}

/// Compact compiled execution plan owned privately by [`crate::CompiledRuleSet`].
#[derive(Clone, Debug)]
pub(crate) struct CompiledPlan {
    pub(crate) patterns: Vec<CompiledPattern>,
    pub(crate) rules: Vec<CompiledRulePlan>,
    pub(crate) token_map: FxHashMap<String, u32>,
    pub(crate) token_words: usize,
    pub(crate) qualified_callees: FxHashMap<(u32, u32), u16>,
    pub(crate) attr_callees: FxHashMap<u32, u16>,
    pub(crate) ident_callees: FxHashMap<u32, u16>,
    pub(crate) kind_buckets: [Option<u16>; AST_KIND_COUNT],
    pub(crate) num_kind_buckets: usize,
    pub(crate) needs_all_calls: bool,
    pub(crate) needs_all_matchable: bool,
    pub(crate) needs_blocks: bool,
    pub(crate) needs_any_call_index: bool,
    pub(crate) needs_any_kind_index: bool,
}

pub(crate) const AST_KIND_COUNT: usize = 46;

/// Maps every [`AstNodeKind`] variant exhaustively to a dense bit index `< 64`.
#[inline]
pub(crate) const fn ast_kind_index(kind: AstNodeKind) -> usize {
    match kind {
        AstNodeKind::Module => 0,
        AstNodeKind::Block => 1,
        AstNodeKind::FunctionDef => 2,
        AstNodeKind::Parameters => 3,
        AstNodeKind::Parameter => 4,
        AstNodeKind::ClassDef => 5,
        AstNodeKind::Decorated => 6,
        AstNodeKind::Call => 7,
        AstNodeKind::KeywordArg => 8,
        AstNodeKind::Attribute => 9,
        AstNodeKind::Subscript => 10,
        AstNodeKind::Slice => 11,
        AstNodeKind::Assign => 12,
        AstNodeKind::AugAssign => 13,
        AstNodeKind::Return => 14,
        AstNodeKind::Raise => 15,
        AstNodeKind::Assert => 16,
        AstNodeKind::Delete => 17,
        AstNodeKind::ControlJump => 18,
        AstNodeKind::If => 19,
        AstNodeKind::Else => 20,
        AstNodeKind::Loop => 21,
        AstNodeKind::Try => 22,
        AstNodeKind::Except => 23,
        AstNodeKind::Finally => 24,
        AstNodeKind::With => 25,
        AstNodeKind::Import => 26,
        AstNodeKind::ExprStmt => 27,
        AstNodeKind::BinaryOp => 28,
        AstNodeKind::UnaryOp => 29,
        AstNodeKind::Compare => 30,
        AstNodeKind::BoolOp => 31,
        AstNodeKind::Operator => 32,
        AstNodeKind::Conditional => 33,
        AstNodeKind::NamedExpr => 34,
        AstNodeKind::Await => 35,
        AstNodeKind::Yield => 36,
        AstNodeKind::Lambda => 37,
        AstNodeKind::Comprehension => 38,
        AstNodeKind::FormatString => 39,
        AstNodeKind::FormatInterpolation => 40,
        AstNodeKind::Identifier => 41,
        AstNodeKind::Literal => 42,
        AstNodeKind::Container => 43,
        AstNodeKind::Hole { .. } => 44,
        AstNodeKind::Opaque(_) => 45,
    }
}

#[inline]
pub(crate) const fn ast_kind_bit(kind: AstNodeKind) -> u64 {
    1u64 << ast_kind_index(kind)
}

#[inline]
pub(crate) fn normalize_op_text(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

struct PlanBuilder {
    patterns: Vec<CompiledPattern>,
    dedup: FxHashMap<CanonicalPatternKey, PatternId>,
    pattern_token_ids: Vec<Vec<u32>>,
    token_map: FxHashMap<String, u32>,
    token_text_by_id: Vec<String>,
    qualified_callees: FxHashMap<(u32, u32), u16>,
    attr_callees: FxHashMap<u32, u16>,
    ident_callees: FxHashMap<u32, u16>,
    kind_buckets: [Option<u16>; AST_KIND_COUNT],
    num_kind_buckets: usize,
    needs_all_calls: bool,
    needs_all_matchable: bool,
    needs_blocks: bool,
}

impl PlanBuilder {
    fn new() -> Self {
        Self {
            patterns: Vec::new(),
            dedup: FxHashMap::default(),
            pattern_token_ids: Vec::new(),
            token_map: FxHashMap::default(),
            token_text_by_id: Vec::new(),
            qualified_callees: FxHashMap::default(),
            attr_callees: FxHashMap::default(),
            ident_callees: FxHashMap::default(),
            kind_buckets: [None; AST_KIND_COUNT],
            num_kind_buckets: 0,
            needs_all_calls: false,
            needs_all_matchable: false,
            needs_blocks: false,
        }
    }

    fn intern_token(&mut self, text: &str) -> u32 {
        if let Some(&id) = self.token_map.get(text) {
            return id;
        }
        let id = self.token_text_by_id.len() as u32;
        self.token_text_by_id.push(text.to_string());
        self.token_map.insert(text.to_string(), id);
        id
    }

    fn intern_qualified_callee(&mut self, obj: u32, attr: u32) -> u16 {
        let next = self.qualified_callees.len() as u16;
        *self.qualified_callees.entry((obj, attr)).or_insert(next)
    }

    fn intern_attr_callee(&mut self, attr: u32) -> u16 {
        let next = self.attr_callees.len() as u16;
        *self.attr_callees.entry(attr).or_insert(next)
    }

    fn intern_ident_callee(&mut self, ident: u32) -> u16 {
        let next = self.ident_callees.len() as u16;
        *self.ident_callees.entry(ident).or_insert(next)
    }

    fn intern_kind_bucket(&mut self, kind: AstNodeKind) -> u16 {
        let idx = ast_kind_index(kind);
        if let Some(b) = self.kind_buckets[idx] {
            return b;
        }
        let b = self.num_kind_buckets as u16;
        self.kind_buckets[idx] = Some(b);
        self.num_kind_buckets += 1;
        b
    }

    /// Interns a `ParsedPattern`, returning `(PatternId, canonical_slot_names)`.
    ///
    /// Canonical slot names are ordered by first DFS appearance so identical patterns
    /// with renamed metavariables (e.g. `foo($X)` and `foo($Y)`) share one compiled plan.
    fn intern_pattern(&mut self, pat: &ParsedPattern) -> (PatternId, Vec<String>) {
        let mut canon_slot_names: Vec<String> = Vec::new();
        let mut canon_slot_map: FxHashMap<String, u16> = FxHashMap::default();
        let mut hole_to_slot: Vec<u16> = vec![u16::MAX; pat.holes.len()];

        let mut cnodes = Vec::new();
        let mut cchildren = Vec::new();
        let mut croot_children = Vec::new();

        let root_children = pat.ast.child_ids(pat.ast.root).to_vec();
        for &rc in &root_children {
            let cid = canonicalize_node(
                pat,
                rc,
                &mut canon_slot_names,
                &mut canon_slot_map,
                &mut hole_to_slot,
                &mut cnodes,
                &mut cchildren,
            );
            croot_children.push(cid);
        }

        let key = CanonicalPatternKey {
            language: pat.language,
            root_children: croot_children,
            nodes: cnodes,
            children: cchildren,
        };

        if let Some(&existing_id) = self.dedup.get(&key) {
            return (existing_id, canon_slot_names);
        }

        let pid = PatternId(self.patterns.len() as u32);
        let single_target = if root_children.len() == 1 {
            let pat_node_id = root_children[0];
            let target = match pat.ast.node(pat_node_id).kind {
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
            Some(target)
        } else {
            None
        };

        // Extract conservative mandatory kinds and identifier tokens.
        let mut required_kinds = 0u64;
        let mut req_tokens_set: FxHashSet<u32> = FxHashSet::default();
        if let Some(target) = single_target {
            self.collect_mandatory(pat, target, &mut required_kinds, &mut req_tokens_set);
        } else {
            for &rc in &root_children {
                self.collect_mandatory(pat, rc, &mut required_kinds, &mut req_tokens_set);
            }
        }
        let mut req_tokens: Vec<u32> = req_tokens_set.into_iter().collect();
        req_tokens.sort_unstable();

        // Build root/callee/keyword discrimination dispatch metadata.
        let dispatch = if let Some(target) = single_target {
            self.build_single_dispatch(pat, target)
        } else {
            self.needs_blocks = true;
            let first_stmt_kind = root_children.first().and_then(|&id| {
                let k = pat.ast.node(id).kind;
                match k {
                    AstNodeKind::Hole { .. } | AstNodeKind::ExprStmt => None,
                    other => Some(other),
                }
            });
            DispatchSpec::MultiStmt { first_stmt_kind }
        };

        // Precompute `trailing_all_ellipsis` for multi-statement memoization.
        let mut trailing_all_ellipsis = vec![false; root_children.len() + 1];
        trailing_all_ellipsis[root_children.len()] = true;
        for i in (0..root_children.len()).rev() {
            let is_stmt_ellipsis = matches!(
                pat.ast.node(root_children[i]).kind,
                AstNodeKind::Hole {
                    kind: HoleKind::StatementEllipsis,
                    ..
                }
            );
            trailing_all_ellipsis[i] = is_stmt_ellipsis && trailing_all_ellipsis[i + 1];
        }

        let slot_count = canon_slot_names.len() as u16;
        self.patterns.push(CompiledPattern {
            ast: pat.ast.clone(),
            hole_to_slot,
            slot_count,
            root_children,
            single_target,
            trailing_all_ellipsis,
            required_kinds,
            required_tokens: TokenMask::Inline(0), // finalized after all tokens are interned
            dispatch,
        });
        self.pattern_token_ids.push(req_tokens);
        self.dedup.insert(key, pid);

        (pid, canon_slot_names)
    }

    fn collect_mandatory(
        &mut self,
        pat: &ParsedPattern,
        node_id: AstNodeId,
        required_kinds: &mut u64,
        req_tokens: &mut FxHashSet<u32>,
    ) {
        let node = pat.ast.node(node_id);
        if matches!(node.kind, AstNodeKind::Hole { .. }) {
            return;
        }
        if !matches!(node.kind, AstNodeKind::Module | AstNodeKind::ExprStmt) {
            *required_kinds |= ast_kind_bit(node.kind);
        }
        if node.kind == AstNodeKind::Identifier {
            let text = pat.ast.node_text(node_id);
            let tid = self.intern_token(text);
            req_tokens.insert(tid);
        }
        for &child in pat.ast.child_ids(node_id) {
            self.collect_mandatory(pat, child, required_kinds, req_tokens);
        }
    }

    fn build_single_dispatch(&mut self, pat: &ParsedPattern, target: AstNodeId) -> DispatchSpec {
        let node = pat.ast.node(target);
        if matches!(node.kind, AstNodeKind::Hole { .. }) {
            self.needs_all_matchable = true;
            return DispatchSpec::SingleNode {
                root_kind: None,
                kind_bucket: None,
                callee: None,
                min_args: 0,
                has_arg_ellipsis: true,
                required_keywords: Vec::new(),
                root_ident: None,
                root_op: None,
            };
        }

        if node.kind == AstNodeKind::Call {
            let pk = pat.ast.child_ids(target);
            let callee = if let Some(&callee_id) = pk.first() {
                let cnode = pat.ast.node(callee_id);
                match cnode.kind {
                    AstNodeKind::Identifier => {
                        let tok = self.intern_token(pat.ast.node_text(callee_id));
                        let b = self.intern_ident_callee(tok);
                        Some(CalleeBucket::Ident(b))
                    }
                    AstNodeKind::Attribute => {
                        let ak = pat.ast.child_ids(callee_id);
                        if ak.len() == 2 && pat.ast.node(ak[1]).kind == AstNodeKind::Identifier {
                            let attr_tok = self.intern_token(pat.ast.node_text(ak[1]));
                            if pat.ast.node(ak[0]).kind == AstNodeKind::Identifier {
                                let obj_tok = self.intern_token(pat.ast.node_text(ak[0]));
                                let b = self.intern_qualified_callee(obj_tok, attr_tok);
                                Some(CalleeBucket::Qualified(b))
                            } else {
                                let b = self.intern_attr_callee(attr_tok);
                                Some(CalleeBucket::Attr(b))
                            }
                        } else {
                            self.needs_all_calls = true;
                            Some(CalleeBucket::Any)
                        }
                    }
                    _ => {
                        self.needs_all_calls = true;
                        Some(CalleeBucket::Any)
                    }
                }
            } else {
                self.needs_all_calls = true;
                Some(CalleeBucket::Any)
            };

            let mut min_args = 0usize;
            let mut has_arg_ellipsis = false;
            let mut required_keywords = Vec::new();
            if !pk.is_empty() {
                for &arg in &pk[1..] {
                    let anode = pat.ast.node(arg);
                    if matches!(
                        anode.kind,
                        AstNodeKind::Hole {
                            kind: HoleKind::ArgumentEllipsis,
                            ..
                        }
                    ) {
                        has_arg_ellipsis = true;
                    } else {
                        min_args += 1;
                        if anode.kind == AstNodeKind::KeywordArg {
                            let kk = pat.ast.child_ids(arg);
                            if let Some(&kname_id) = kk.first()
                                && pat.ast.node(kname_id).kind == AstNodeKind::Identifier
                            {
                                let ktok = self.intern_token(pat.ast.node_text(kname_id));
                                required_keywords.push(ktok);
                            }
                        }
                    }
                }
            }
            required_keywords.sort_unstable();
            required_keywords.dedup();

            return DispatchSpec::SingleNode {
                root_kind: Some(AstNodeKind::Call),
                kind_bucket: None,
                callee,
                min_args,
                has_arg_ellipsis,
                required_keywords,
                root_ident: None,
                root_op: None,
            };
        }

        let kind_bucket = Some(self.intern_kind_bucket(node.kind));
        let root_ident = if node.kind == AstNodeKind::Identifier {
            Some(self.intern_token(pat.ast.node_text(target)))
        } else {
            None
        };
        let root_op = if matches!(
            node.kind,
            AstNodeKind::BinaryOp
                | AstNodeKind::UnaryOp
                | AstNodeKind::BoolOp
                | AstNodeKind::AugAssign
        ) {
            Some(pat.ast.op_text(target).to_string())
        } else {
            None
        };

        DispatchSpec::SingleNode {
            root_kind: Some(node.kind),
            kind_bucket,
            callee: None,
            min_args: 0,
            has_arg_ellipsis: false,
            required_keywords: Vec::new(),
            root_ident,
            root_op,
        }
    }

    fn compile_formula(&mut self, formula: &CompiledFormula) -> (CompiledFormulaPlan, Vec<String>) {
        match formula {
            CompiledFormula::Pattern { patterns } => {
                let mut refs = Vec::with_capacity(patterns.len());
                let mut slot_names = Vec::new();
                let mut slot_lookup: FxHashMap<String, u16> = FxHashMap::default();
                for pat in patterns {
                    let (pid, pat_slots) = self.intern_pattern(pat);
                    let slot_map = map_slots(&pat_slots, &mut slot_names, &mut slot_lookup);
                    refs.push(PatternRef {
                        language: pat.language,
                        pattern_id: pid,
                        slot_map,
                    });
                }
                (
                    CompiledFormulaPlan::Pattern {
                        slot_count: slot_names.len() as u16,
                        patterns: refs,
                    },
                    slot_names,
                )
            }
            CompiledFormula::Either { alternatives } => {
                let mut slot_names = Vec::new();
                let mut slot_lookup: FxHashMap<String, u16> = FxHashMap::default();
                let mut compiled_alts = Vec::with_capacity(alternatives.len());
                for alt in alternatives {
                    let (alt_plan, alt_slots) = self.compile_formula(alt);
                    let remap = map_slots(&alt_slots, &mut slot_names, &mut slot_lookup);
                    compiled_alts.push((alt_plan, remap));
                }
                (
                    CompiledFormulaPlan::Either {
                        slot_count: slot_names.len() as u16,
                        alternatives: compiled_alts,
                    },
                    slot_names,
                )
            }
            CompiledFormula::Conjunction {
                positives,
                insides,
                nots,
                focus_metavariable,
            } => {
                let mut slot_names = Vec::new();
                let mut slot_lookup: FxHashMap<String, u16> = FxHashMap::default();

                let mut pos_plans = Vec::with_capacity(positives.len());
                for pos in positives {
                    let (p_plan, p_slots) = self.compile_formula(pos);
                    let remap = map_slots(&p_slots, &mut slot_names, &mut slot_lookup);
                    pos_plans.push((p_plan, remap));
                }

                let mut inside_plans = Vec::with_capacity(insides.len());
                for inside_pats in insides {
                    let mut refs = Vec::with_capacity(inside_pats.len());
                    for pat in inside_pats {
                        let (pid, pat_slots) = self.intern_pattern(pat);
                        let slot_map = map_slots(&pat_slots, &mut slot_names, &mut slot_lookup);
                        refs.push(PatternRef {
                            language: pat.language,
                            pattern_id: pid,
                            slot_map,
                        });
                    }
                    inside_plans.push(refs);
                }

                let mut not_plans = Vec::with_capacity(nots.len());
                for not_pats in nots {
                    let mut refs = Vec::with_capacity(not_pats.len());
                    for pat in not_pats {
                        let (pid, pat_slots) = self.intern_pattern(pat);
                        let slot_map = map_slots(&pat_slots, &mut slot_names, &mut slot_lookup);
                        refs.push(PatternRef {
                            language: pat.language,
                            pattern_id: pid,
                            slot_map,
                        });
                    }
                    not_plans.push(refs);
                }

                let focus_slot = focus_metavariable
                    .as_ref()
                    .and_then(|name| slot_lookup.get(name).copied());

                (
                    CompiledFormulaPlan::Conjunction {
                        slot_count: slot_names.len() as u16,
                        positives: pos_plans,
                        insides: inside_plans,
                        nots: not_plans,
                        focus_slot,
                    },
                    slot_names,
                )
            }
        }
    }

    fn finish(mut self, rules: Vec<CompiledRulePlan>, _meta: &[CompiledRuleMeta]) -> CompiledPlan {
        let num_tokens = self.token_text_by_id.len();
        let token_words = num_tokens.div_ceil(64).max(1);
        for (pat, req_ids) in self.patterns.iter_mut().zip(self.pattern_token_ids.iter()) {
            pat.required_tokens = TokenMask::from_ids(req_ids, token_words);
        }

        let needs_any_call_index = self.needs_all_calls
            || !self.qualified_callees.is_empty()
            || !self.attr_callees.is_empty()
            || !self.ident_callees.is_empty();
        let needs_any_kind_index = self.num_kind_buckets > 0;

        CompiledPlan {
            patterns: self.patterns,
            rules,
            token_map: self.token_map,
            token_words,
            qualified_callees: self.qualified_callees,
            attr_callees: self.attr_callees,
            ident_callees: self.ident_callees,
            kind_buckets: self.kind_buckets,
            num_kind_buckets: self.num_kind_buckets,
            needs_all_calls: self.needs_all_calls,
            needs_all_matchable: self.needs_all_matchable,
            needs_blocks: self.needs_blocks,
            needs_any_call_index,
            needs_any_kind_index,
        }
    }
}

fn map_slots(
    names: &[String],
    out_names: &mut Vec<String>,
    lookup: &mut FxHashMap<String, u16>,
) -> Vec<u16> {
    let mut remap = Vec::with_capacity(names.len());
    for name in names {
        let slot = if let Some(&existing) = lookup.get(name) {
            existing
        } else {
            let s = out_names.len() as u16;
            out_names.push(name.clone());
            lookup.insert(name.clone(), s);
            s
        };
        remap.push(slot);
    }
    remap
}

fn canonicalize_node(
    pat: &ParsedPattern,
    node_id: AstNodeId,
    slot_names: &mut Vec<String>,
    slot_map: &mut FxHashMap<String, u16>,
    hole_to_slot: &mut [u16],
    cnodes: &mut Vec<CanonicalNode>,
    cchildren: &mut Vec<u32>,
) -> u32 {
    let node = pat.ast.node(node_id);
    if let AstNodeKind::Hole { kind, index } = node.kind {
        let slot = if kind == HoleKind::Metavariable {
            if let Some(hole) = pat.holes.get(index as usize)
                && let PatternHoleKind::Metavariable { name } = &hole.kind
            {
                let s = if let Some(&existing) = slot_map.get(name) {
                    existing
                } else {
                    let s = slot_names.len() as u16;
                    slot_names.push(name.clone());
                    slot_map.insert(name.clone(), s);
                    s
                };
                hole_to_slot[index as usize] = s;
                Some(s)
            } else {
                None
            }
        } else {
            None
        };
        let cid = cnodes.len() as u32;
        cnodes.push(CanonicalNode::Hole(kind, slot));
        return cid;
    }

    let kids = pat.ast.child_ids(node_id).to_vec();
    let mut kid_ids = Vec::with_capacity(kids.len());
    for &k in &kids {
        kid_ids.push(canonicalize_node(
            pat,
            k,
            slot_names,
            slot_map,
            hole_to_slot,
            cnodes,
            cchildren,
        ));
    }

    let children_start = cchildren.len() as u32;
    let children_len = kid_ids.len() as u32;
    cchildren.extend(kid_ids);

    let text = match node.kind {
        AstNodeKind::Identifier => Some(pat.ast.node_text(node_id).to_string()),
        AstNodeKind::Literal => Some(pat.ast.node_text(node_id).trim().to_string()),
        AstNodeKind::Operator => Some(normalize_op_text(pat.ast.node_text(node_id))),
        _ => None,
    };
    let op = if matches!(
        node.kind,
        AstNodeKind::BinaryOp | AstNodeKind::UnaryOp | AstNodeKind::BoolOp | AstNodeKind::AugAssign
    ) {
        Some(pat.ast.op_text(node_id).to_string())
    } else {
        None
    };

    let cid = cnodes.len() as u32;
    cnodes.push(CanonicalNode::Node {
        kind: node.kind,
        detail: node.detail,
        text,
        op,
        children_start,
        children_len,
    });
    cid
}

impl CompiledPlan {
    pub(crate) fn build(meta: &[CompiledRuleMeta], compiled_rules: &[CompiledRule]) -> Self {
        let mut builder = PlanBuilder::new();
        let mut rule_plans = Vec::with_capacity(compiled_rules.len());
        for rule in compiled_rules {
            match rule {
                CompiledRule::Search { formula } => {
                    let (fplan, _) = builder.compile_formula(formula);
                    rule_plans.push(CompiledRulePlan::Search { formula: fplan });
                }
                CompiledRule::Taint {
                    sources,
                    sanitizers,
                    sinks,
                } => {
                    let compile_clauses =
                        |b: &mut PlanBuilder, clauses: &[crate::compiler::CompiledTaintClause]| {
                            clauses
                                .iter()
                                .map(|c| {
                                    let (fplan, _) = b.compile_formula(&c.formula);
                                    CompiledTaintClausePlan {
                                        kind: c.kind,
                                        exact: c.exact,
                                        formula: fplan,
                                    }
                                })
                                .collect::<Vec<_>>()
                        };
                    let srcs = compile_clauses(&mut builder, sources);
                    let sans = compile_clauses(&mut builder, sanitizers);
                    let snks = compile_clauses(&mut builder, sinks);
                    rule_plans.push(CompiledRulePlan::Taint {
                        sources: srcs,
                        sanitizers: sans,
                        sinks: snks,
                    });
                }
            }
        }
        builder.finish(rule_plans, meta)
    }

    #[inline]
    pub(crate) fn token_id(&self, text: &str) -> Option<u32> {
        self.token_map.get(text).copied()
    }
}
