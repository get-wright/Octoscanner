use crate::compiler::{
    CompiledFormula, CompiledRule, CompiledRuleMeta, CompiledTaintClause,
    collect_raw_indirect_sink_hints,
};
use crate::names::RuleNames;
use crate::semantics::{
    Gap, case_capture, comprehension_bracket, content_wildcard, declarator_layer, go_keyword,
    hole_names, is_async, is_container_wildcard, is_decorator, is_ellipsis_literal, is_from_import,
    is_fstring_wildcard, is_gap, is_go_alias, is_go_declaration, is_go_struct, is_new_expression,
    is_prototype, is_template_name, template_base,
};
use crate::text_regex::TextRegex;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, DirectCallPatternSpec, HoleKind, LanguageId,
    NormalizedAst, ParsedPattern, PatternHoleKind, TaintClauseKind,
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
        surrounds: bool,
        /// Whether the order of its matches can count, see [`crate::matcher::is_joined_late`].
        ordered: bool,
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
        not_insides: Vec<Vec<PatternRef>>,
        /// Without a slot if nothing binds the metavariable, which never matches.
        regexes: Vec<(Option<u16>, TextRegex)>,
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
pub(crate) struct CompiledIndirectHint {
    pub(crate) language: LanguageId,
    pub(crate) call: DirectCallPatternSpec,
    pub(crate) focus_arg_index: Option<usize>,
    pub(crate) excluded_calls: Vec<DirectCallPatternSpec>,
    pub(crate) inside_groups: Vec<PatternId>,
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
        indirect_hints: Vec<CompiledIndirectHint>,
    },
}

/// Dense identifier for a callee bucket inside the shared Call discrimination trie.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub(crate) struct CallBucketId(pub(crate) u16);

/// Dense identifier for a shared node inside the root/callee/keyword discrimination trie.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct CallTrieNodeId(pub(crate) u32);

/// Shared discrimination trie node grouping Call patterns by `(CalleeBucket, required_keywords)`.
#[derive(Clone, Debug)]
pub(crate) struct CallTrieNode {
    pub(crate) bucket: CallBucketId,
    /// Sorted tracked keyword slot IDs along the trie path from bucket root to this node.
    pub(crate) kw_slots: Vec<u16>,
    /// Bitmask of `kw_slots` when all tracked keywords in this bucket fit in `u64`.
    pub(crate) kw_mask: u64,
    /// Exact keyword token IDs used only if a single callee bucket exceeds 64 distinct keywords.
    pub(crate) overflow_kw_tokens: Vec<u32>,
    /// Child trie transitions keyed by next tracked keyword slot ID.
    pub(crate) children: Vec<(u16, CallTrieNodeId)>,
}

/// Per-callee metadata inside the shared Call discrimination trie.
#[derive(Clone, Debug)]
pub(crate) struct CallBucketPlan {
    pub(crate) root_trie_node: CallTrieNodeId,
    pub(crate) has_no_kw_pattern: bool,
    pub(crate) kw_to_slot: FxHashMap<u32, u16>,
    pub(crate) kw_slot_count: usize,
    pub(crate) has_kw_overflow: bool,
}

/// Cleanly separated dispatch metadata per compiled pattern shape.
#[derive(Clone, Debug)]
pub(crate) enum DispatchSpec {
    Call {
        trie_node: CallTrieNodeId,
        min_args: usize,
        has_arg_ellipsis: bool,
    },
    Node {
        kind_bucket: u16,
        root_ident: Option<u32>,
        root_op: Option<String>,
    },
    AnyMatchable,
    MultiStmt {
        first_stmt_kind: Option<AstNodeKind>,
    },
}

/// Shared compact bitset stored inline for ≤ 64 tokens and on the heap otherwise.
#[derive(Clone, Debug)]
pub(crate) enum TokenBitSet {
    Inline(u64),
    Heap(Vec<u64>),
}

impl TokenBitSet {
    pub(crate) fn new(word_count: usize) -> Self {
        if word_count <= 1 {
            Self::Inline(0)
        } else {
            Self::Heap(vec![0u64; word_count])
        }
    }

    pub(crate) fn from_ids(ids: &[u32], word_count: usize) -> Self {
        let mut bits = Self::new(word_count);
        for &id in ids {
            bits.set(id);
        }
        bits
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

    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Inline(bits) => *bits == 0,
            Self::Heap(words) => words.iter().all(|&word| word == 0),
        }
    }

    #[inline]
    pub(crate) fn is_subset_of(&self, superset: &Self) -> bool {
        match (self, superset) {
            (Self::Inline(req), Self::Inline(have)) => (req & have) == *req,
            (Self::Heap(req), Self::Heap(have)) => {
                req.iter().zip(have.iter()).all(|(&r, &h)| (r & h) == r)
            }
            _ => true,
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
    /// The names standing for a metavariable inside a template name such as `f<$T>`.
    pub(crate) template_holes: Vec<String>,
    pub(crate) root_children: Vec<AstNodeId>,
    /// Unwrapped single-node pattern target when `root_children.len() == 1`.
    pub(crate) single_target: Option<AstNodeId>,
    /// Conservative bitmask of required `AstNodeKind`s outside holes (excluding `Module`/`ExprStmt`).
    pub(crate) required_kinds: u64,
    /// Conservative bitset of required identifier tokens outside holes.
    pub(crate) required_tokens: TokenBitSet,
    /// Root/callee/keyword discrimination dispatch metadata.
    pub(crate) dispatch: DispatchSpec,
}

/// Node descriptor used strictly for exact structural deduplication across rules.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum CanonicalNode {
    /// Kind, canonical slot and, for string-content holes, the required literal.
    Hole(HoleKind, Option<u16>, Option<String>),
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
    pub(crate) names: RuleNames,
    pub(crate) token_map: FxHashMap<String, u32>,
    pub(crate) token_words: usize,
    pub(crate) qualified_callees: FxHashMap<(u32, u32), CallBucketId>,
    pub(crate) attr_callees: FxHashMap<u32, CallBucketId>,
    pub(crate) ident_callees: FxHashMap<u32, CallBucketId>,
    pub(crate) any_call_bucket: Option<CallBucketId>,
    pub(crate) call_buckets: Vec<CallBucketPlan>,
    pub(crate) call_trie: Vec<CallTrieNode>,
    pub(crate) kind_buckets: [Option<u16>; AST_KIND_COUNT],
    pub(crate) num_kind_buckets: usize,
    pub(crate) needs_all_matchable: bool,
    pub(crate) needs_blocks: bool,
    pub(crate) needs_any_call_index: bool,
    pub(crate) needs_any_kind_index: bool,
}

pub(crate) const AST_KIND_COUNT: usize = 55;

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
        AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast => 7,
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
        AstNodeKind::Switch => 46,
        AstNodeKind::Case => 47,
        AstNodeKind::Defer => 48,
        AstNodeKind::LabeledStmt => 49,
        AstNodeKind::Declaration | AstNodeKind::AmbiguousDeclOrCtor => 50,
        AstNodeKind::Label => 51,
        AstNodeKind::Goto => 52,
        AstNodeKind::Cast => 53,
        AstNodeKind::PreprocDirective => 54,
    }
}

#[inline]
pub(crate) const fn ast_kind_bit(kind: AstNodeKind) -> u64 {
    1u64 << ast_kind_index(kind)
}

#[inline]
pub(crate) fn normalize_op_text(text: &str) -> String {
    op_words(text).collect::<Vec<_>>().join(" ")
}

/// The words of an operator such as `is not`, which can be on lines joined by a backslash.
pub(crate) fn op_words(text: &str) -> impl Iterator<Item = &str> {
    let words = text.split(|c: char| c.is_whitespace() || c == '\\');
    words.filter(|word| !word.is_empty())
}

struct PlanBuilder {
    patterns: Vec<CompiledPattern>,
    dedup: FxHashMap<CanonicalPatternKey, PatternId>,
    pattern_token_ids: Vec<Vec<u32>>,
    token_map: FxHashMap<String, u32>,
    qualified_callees: FxHashMap<(u32, u32), CallBucketId>,
    attr_callees: FxHashMap<u32, CallBucketId>,
    ident_callees: FxHashMap<u32, CallBucketId>,
    any_call_bucket: Option<CallBucketId>,
    call_buckets: Vec<CallBucketPlan>,
    call_trie: Vec<CallTrieNode>,
    kind_buckets: [Option<u16>; AST_KIND_COUNT],
    num_kind_buckets: usize,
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
            qualified_callees: FxHashMap::default(),
            attr_callees: FxHashMap::default(),
            ident_callees: FxHashMap::default(),
            any_call_bucket: None,
            call_buckets: Vec::new(),
            call_trie: Vec::new(),
            kind_buckets: [None; AST_KIND_COUNT],
            num_kind_buckets: 0,
            needs_all_matchable: false,
            needs_blocks: false,
        }
    }

    fn intern_token(&mut self, text: &str) -> u32 {
        if let Some(&id) = self.token_map.get(text) {
            return id;
        }
        let id = self.token_map.len() as u32;
        self.token_map.insert(text.to_string(), id);
        id
    }

    fn alloc_call_bucket(&mut self) -> CallBucketId {
        let bucket = CallBucketId(self.call_buckets.len() as u16);
        let root_trie_node = CallTrieNodeId(self.call_trie.len() as u32);
        self.call_trie.push(CallTrieNode {
            bucket,
            kw_slots: Vec::new(),
            kw_mask: 0,
            overflow_kw_tokens: Vec::new(),
            children: Vec::new(),
        });
        self.call_buckets.push(CallBucketPlan {
            root_trie_node,
            has_no_kw_pattern: false,
            kw_to_slot: FxHashMap::default(),
            kw_slot_count: 0,
            has_kw_overflow: false,
        });
        bucket
    }

    fn intern_qualified_callee(&mut self, obj: u32, attr: u32) -> CallBucketId {
        if let Some(&b) = self.qualified_callees.get(&(obj, attr)) {
            return b;
        }
        let b = self.alloc_call_bucket();
        self.qualified_callees.insert((obj, attr), b);
        b
    }

    fn intern_attr_callee(&mut self, attr: u32) -> CallBucketId {
        if let Some(&b) = self.attr_callees.get(&attr) {
            return b;
        }
        let b = self.alloc_call_bucket();
        self.attr_callees.insert(attr, b);
        b
    }

    fn intern_ident_callee(&mut self, ident: u32) -> CallBucketId {
        if let Some(&b) = self.ident_callees.get(&ident) {
            return b;
        }
        let b = self.alloc_call_bucket();
        self.ident_callees.insert(ident, b);
        b
    }

    fn intern_any_call_bucket(&mut self) -> CallBucketId {
        if let Some(b) = self.any_call_bucket {
            return b;
        }
        let b = self.alloc_call_bucket();
        self.any_call_bucket = Some(b);
        b
    }

    /// Inserts a sorted required-keyword path into the callee bucket's shared discrimination trie.
    fn intern_call_trie_node(
        &mut self,
        bucket: CallBucketId,
        req_kw_tokens: &[u32],
    ) -> CallTrieNodeId {
        let b_idx = bucket.0 as usize;
        if req_kw_tokens.is_empty() {
            self.call_buckets[b_idx].has_no_kw_pattern = true;
            return self.call_buckets[b_idx].root_trie_node;
        }

        // Map each required keyword token to a dense bucket-local slot.
        let mut kw_slots = Vec::with_capacity(req_kw_tokens.len());
        let mut overflow = self.call_buckets[b_idx].has_kw_overflow;
        for &tok in req_kw_tokens {
            let slot = if let Some(&s) = self.call_buckets[b_idx].kw_to_slot.get(&tok) {
                s
            } else {
                let next = self.call_buckets[b_idx].kw_slot_count;
                if next >= 64 {
                    overflow = true;
                }
                let s = next as u16;
                self.call_buckets[b_idx].kw_slot_count = next + 1;
                self.call_buckets[b_idx].kw_to_slot.insert(tok, s);
                s
            };
            kw_slots.push(slot);
        }
        kw_slots.sort_unstable();
        kw_slots.dedup();
        if overflow {
            self.call_buckets[b_idx].has_kw_overflow = true;
            self.call_buckets[b_idx].has_no_kw_pattern = true;
        }

        // Walk/extend the shared discrimination trie path by sorted keyword slots.
        let mut cur = self.call_buckets[b_idx].root_trie_node;
        let mut path_slots = Vec::with_capacity(kw_slots.len());
        let mut path_mask = 0u64;
        for (i, &slot) in kw_slots.iter().enumerate() {
            path_slots.push(slot);
            if slot < 64 {
                path_mask |= 1u64 << (slot as usize);
            }
            let existing = self.call_trie[cur.0 as usize]
                .children
                .iter()
                .find(|&&(s, _)| s == slot)
                .map(|&(_, id)| id);
            cur = if let Some(next_id) = existing {
                if overflow && i + 1 == kw_slots.len() {
                    self.call_trie[next_id.0 as usize].overflow_kw_tokens = req_kw_tokens.to_vec();
                }
                next_id
            } else {
                let next_id = CallTrieNodeId(self.call_trie.len() as u32);
                let overflow_kw_tokens = if overflow && i + 1 == kw_slots.len() {
                    req_kw_tokens.to_vec()
                } else {
                    Vec::new()
                };
                self.call_trie.push(CallTrieNode {
                    bucket,
                    kw_slots: path_slots.clone(),
                    kw_mask: path_mask,
                    overflow_kw_tokens,
                    children: Vec::new(),
                });
                self.call_trie[cur.0 as usize]
                    .children
                    .push((slot, next_id));
                next_id
            };
        }
        cur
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

        // Build root/callee/keyword discrimination trie dispatch entry.
        let dispatch = if let Some(target) = single_target {
            self.build_single_dispatch(pat, target)
        } else {
            self.needs_blocks = true;
            let first_stmt_kind = root_children.first().and_then(|&id| {
                let k = pat.ast.node(id).kind;
                match k {
                    AstNodeKind::Hole { .. } | AstNodeKind::ExprStmt => None,
                    // A C or C++ assignment also matches a declaration's initializer.
                    AstNodeKind::Assign
                        if matches!(pat.language, LanguageId::C | LanguageId::Cpp) =>
                    {
                        None
                    }
                    other => Some(other),
                }
            });
            DispatchSpec::MultiStmt { first_stmt_kind }
        };

        let slot_count = canon_slot_names.len() as u16;
        self.patterns.push(CompiledPattern {
            ast: pat.ast.clone(),
            hole_to_slot,
            slot_count,
            template_holes: hole_names(pat).map(|(name, _)| name.to_string()).collect(),
            root_children,
            single_target,
            required_kinds,
            required_tokens: TokenBitSet::Inline(0), // finalized after all tokens are interned
            dispatch,
        });
        self.pattern_token_ids.push(req_tokens);
        self.dedup.insert(key, pid);

        (pid, canon_slot_names)
    }

    fn intern_pattern_list(
        &mut self,
        patterns: &[ParsedPattern],
        slot_names: &mut Vec<String>,
        slot_lookup: &mut FxHashMap<String, u16>,
    ) -> Vec<PatternRef> {
        let mut refs = Vec::with_capacity(patterns.len());
        for pat in patterns {
            let (pid, pat_slots) = self.intern_pattern(pat);
            let slot_map = map_slots(&pat_slots, slot_names, slot_lookup);
            refs.push(PatternRef {
                language: pat.language,
                pattern_id: pid,
                slot_map,
            });
        }
        refs
    }

    fn collect_mandatory(
        &mut self,
        pat: &ParsedPattern,
        node_id: AstNodeId,
        required_kinds: &mut u64,
        req_tokens: &mut FxHashSet<u32>,
    ) {
        let node = pat.ast.node(node_id);
        let ellipsis_segment = node
            .parent
            .is_some_and(|p| pat.ast.node(p).kind == AstNodeKind::FormatString)
            && is_gap(&pat.ast, node_id, Gap::Segments);
        if matches!(node.kind, AstNodeKind::Hole { .. })
            || is_fstring_wildcard(&pat.ast, node_id)
            || is_ellipsis_literal(&pat.ast, node_id)
            || ellipsis_segment
        {
            return;
        }
        // C and C++ `Operator` nodes are qualifiers, which a matching function may not have.
        if node.kind == AstNodeKind::Operator
            && matches!(pat.language, LanguageId::C | LanguageId::Cpp)
        {
            return;
        }
        // A C++ lambda rule says nothing about captures, and an empty list accepts none.
        if pat.language == LanguageId::Cpp && node.kind == AstNodeKind::Lambda {
            *required_kinds |= ast_kind_bit(node.kind);
            if let Some(&body) = pat.ast.child_ids(node_id).last() {
                self.collect_mandatory(pat, body, required_kinds, req_tokens);
            }
            return;
        }
        // A Go `K: V` also matches a composite element, which is not a label.
        if is_go_keyed_element(&pat.ast, node_id) {
            for &child in pat.ast.child_ids(node_id) {
                if pat.ast.node(child).kind == AstNodeKind::ExprStmt {
                    self.collect_mandatory(pat, child, required_kinds, req_tokens);
                }
            }
            return;
        }
        // Guards of a `case` are ignored.
        if pat.language == LanguageId::Python
            && node.kind == AstNodeKind::Comprehension
            && node
                .parent
                .is_some_and(|p| matches!(pat.ast.node(p).kind, AstNodeKind::Opaque(_)))
        {
            return;
        }
        // `case $P` binds a pattern of any form.
        if matches!(node.kind, AstNodeKind::Opaque(_)) && case_capture(&pat.ast, node_id).is_some()
        {
            return;
        }
        // `[...]` and `{...}` also stand for comprehensions and dicts.
        if is_container_wildcard(&pat.ast, node_id) {
            return;
        }
        // `@x()` and `@x(...)` also match a bare `@x`, which is not a call.
        if is_decorator(&pat.ast, node_id)
            && let [call] = pat.ast.child_ids(node_id)
            && pat.ast.node(*call).kind == AstNodeKind::Call
            && let [callee, args @ ..] = pat.ast.child_ids(*call)
            && args.iter().all(|&a| is_gap(&pat.ast, a, Gap::Arguments))
        {
            self.collect_mandatory(pat, *callee, required_kinds, req_tokens);
            return;
        }
        // A prototype also matches a class member, which is not a declaration node.
        if !matches!(node.kind, AstNodeKind::Module | AstNodeKind::ExprStmt)
            && !is_prototype(&pat.ast, node_id)
        {
            *required_kinds |= ast_kind_bit(node.kind);
        }
        if node.kind == AstNodeKind::Identifier {
            let text = pat.ast.node_text(node_id);
            // Template arguments need not be written the same way in the code.
            if !is_template_name(&pat.ast, text) {
                let tid = self.intern_token(text);
                req_tokens.insert(tid);
            }
        }
        for &child in pat.ast.child_ids(node_id) {
            self.collect_mandatory(pat, child, required_kinds, req_tokens);
        }
    }

    fn build_single_dispatch(&mut self, pat: &ParsedPattern, target: AstNodeId) -> DispatchSpec {
        let node = pat.ast.node(target);
        // These match more than one node kind, so they cannot use a kind bucket.
        if matches!(node.kind, AstNodeKind::Hole { .. })
            || is_fstring_wildcard(&pat.ast, target)
            || is_ellipsis_literal(&pat.ast, target)
        {
            self.needs_all_matchable = true;
            return DispatchSpec::AnyMatchable;
        }

        if is_prototype(&pat.ast, target)
            || is_container_wildcard(&pat.ast, target)
            || is_go_keyed_element(&pat.ast, target)
            || is_go_declaration(&pat.ast, target)
        {
            self.needs_all_matchable = true;
            return DispatchSpec::AnyMatchable;
        }

        // Placement arguments move the type and arity, so `new` cannot use the call trie.
        if is_new_expression(&pat.ast, target) {
            self.needs_all_matchable = true;
            return DispatchSpec::AnyMatchable;
        }

        if matches!(
            node.kind,
            AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast
        ) {
            let pk = pat.ast.child_ids(target);
            let bucket = match pk.first().map(|&id| (id, pat.ast.node(id).kind)) {
                // A template name in a rule is compared with its arguments.
                Some((callee_id, AstNodeKind::Identifier))
                    if !is_template_name(&pat.ast, pat.ast.node_text(callee_id)) =>
                {
                    let tok = self.intern_token(pat.ast.node_text(callee_id));
                    self.intern_ident_callee(tok)
                }
                Some((callee_id, AstNodeKind::Attribute)) => {
                    let ak = pat.ast.child_ids(callee_id);
                    if ak.len() == 2
                        && pat.ast.node(ak[1]).kind == AstNodeKind::Identifier
                        && !is_template_name(&pat.ast, pat.ast.node_text(ak[1]))
                    {
                        let attr_tok = self.intern_token(pat.ast.node_text(ak[1]));
                        if pat.ast.node(ak[0]).kind == AstNodeKind::Identifier {
                            let obj_tok = self.intern_token(pat.ast.node_text(ak[0]));
                            self.intern_qualified_callee(obj_tok, attr_tok)
                        } else {
                            self.intern_attr_callee(attr_tok)
                        }
                    } else {
                        self.intern_any_call_bucket()
                    }
                }
                _ => self.intern_any_call_bucket(),
            };

            let mut min_args = 0usize;
            let mut has_arg_ellipsis = false;
            let mut required_keywords = Vec::new();
            if !pk.is_empty() {
                for &arg in &pk[1..] {
                    let anode = pat.ast.node(arg);
                    if is_gap(&pat.ast, arg, Gap::Arguments) {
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
            let trie_node = self.intern_call_trie_node(bucket, &required_keywords);

            return DispatchSpec::Call {
                trie_node,
                min_args,
                has_arg_ellipsis,
            };
        }

        let kind_bucket = self.intern_kind_bucket(node.kind);
        let root_ident = if node.kind == AstNodeKind::Identifier
            && !is_template_name(&pat.ast, pat.ast.node_text(target))
        {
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

        DispatchSpec::Node {
            kind_bucket,
            root_ident,
            root_op,
        }
    }

    /// `ordered` says whether it is part of a term whose first match counts.
    fn compile_formula(
        &mut self,
        formula: &CompiledFormula,
        ordered: bool,
    ) -> (CompiledFormulaPlan, Vec<String>) {
        match formula {
            CompiledFormula::Pattern {
                patterns,
                surrounds,
            } => {
                let mut slot_names = Vec::new();
                let mut slot_lookup: FxHashMap<String, u16> = FxHashMap::default();
                let refs = self.intern_pattern_list(patterns, &mut slot_names, &mut slot_lookup);
                (
                    CompiledFormulaPlan::Pattern {
                        slot_count: slot_names.len() as u16,
                        patterns: refs,
                        surrounds: *surrounds,
                        ordered,
                    },
                    slot_names,
                )
            }
            CompiledFormula::Either { alternatives } => {
                let mut slot_names = Vec::new();
                let mut slot_lookup: FxHashMap<String, u16> = FxHashMap::default();
                let mut compiled_alts = Vec::with_capacity(alternatives.len());
                for alt in alternatives {
                    let (alt_plan, alt_slots) = self.compile_formula(alt, ordered);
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
                not_insides,
                regexes,
                focus_metavariable,
            } => {
                let mut slot_names = Vec::new();
                let mut slot_lookup: FxHashMap<String, u16> = FxHashMap::default();

                let mut pos_plans = Vec::with_capacity(positives.len());
                for pos in positives {
                    let (p_plan, p_slots) =
                        self.compile_formula(pos, ordered || pos.may_surround());
                    let remap = map_slots(&p_slots, &mut slot_names, &mut slot_lookup);
                    pos_plans.push((p_plan, remap));
                }

                let [inside_plans, not_plans, not_inside_plans] =
                    [insides, nots, not_insides].map(|lists| {
                        let intern = |patterns: &Vec<ParsedPattern>| {
                            self.intern_pattern_list(patterns, &mut slot_names, &mut slot_lookup)
                        };
                        lists.iter().map(intern).collect()
                    });

                let regexes = regexes
                    .iter()
                    .map(|(name, regex)| (slot_lookup.get(name).copied(), regex.clone()))
                    .collect();
                let focus_slot = focus_metavariable
                    .as_ref()
                    .and_then(|name| slot_lookup.get(name).copied());

                (
                    CompiledFormulaPlan::Conjunction {
                        slot_count: slot_names.len() as u16,
                        positives: pos_plans,
                        insides: inside_plans,
                        nots: not_plans,
                        not_insides: not_inside_plans,
                        regexes,
                        focus_slot,
                    },
                    slot_names,
                )
            }
        }
    }

    fn finish(mut self, rules: Vec<CompiledRulePlan>, names: RuleNames) -> CompiledPlan {
        let token_words = self.token_map.len().div_ceil(64).max(1);
        for (pat, req_ids) in self.patterns.iter_mut().zip(self.pattern_token_ids.iter()) {
            pat.required_tokens = TokenBitSet::from_ids(req_ids, token_words);
        }

        let needs_any_call_index = !self.call_buckets.is_empty();
        let needs_any_kind_index = self.num_kind_buckets > 0;

        CompiledPlan {
            patterns: self.patterns,
            rules,
            names,
            token_map: self.token_map,
            token_words,
            qualified_callees: self.qualified_callees,
            attr_callees: self.attr_callees,
            ident_callees: self.ident_callees,
            any_call_bucket: self.any_call_bucket,
            call_buckets: self.call_buckets,
            call_trie: self.call_trie,
            kind_buckets: self.kind_buckets,
            num_kind_buckets: self.num_kind_buckets,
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

fn is_go_keyed_element(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.language == LanguageId::Go && ast.node(id).kind == AstNodeKind::LabeledStmt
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
        let binds = matches!(kind, HoleKind::Metavariable | HoleKind::StringContent);
        let slot = if binds {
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
        let wildcard =
            (kind == HoleKind::StringContent).then(|| content_wildcard(&pat.ast, node_id));
        cnodes.push(CanonicalNode::Hole(kind, slot, wildcard));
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
        AstNodeKind::BinaryOp
            | AstNodeKind::UnaryOp
            | AstNodeKind::BoolOp
            | AstNodeKind::Assign
            | AstNodeKind::AugAssign
            | AstNodeKind::Attribute
    ) {
        Some(pat.ast.op_text(node_id).to_string())
    } else {
        // Text-only distinctions must keep otherwise identical patterns apart.
        is_from_import(&pat.ast, node_id)
            .then(|| "from".to_string())
            .or_else(|| go_keyword(&pat.ast, node_id).map(str::to_string))
            .or_else(|| is_go_alias(&pat.ast, node_id).then(|| "alias".to_string()))
            .or_else(|| is_go_struct(&pat.ast, node_id).then(|| "struct".to_string()))
            .or_else(|| is_async(&pat.ast, node_id).then(|| "async".to_string()))
            .or_else(|| is_new_expression(&pat.ast, node_id).then(|| "new".to_string()))
            .or_else(|| declarator_layer(&pat.ast, node_id).map(str::to_string))
            .or_else(|| comprehension_bracket(&pat.ast, node_id).map(String::from))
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
    pub(crate) fn build(metas: &[CompiledRuleMeta], compiled_rules: &[CompiledRule]) -> Self {
        let mut builder = PlanBuilder::new();
        let mut rule_plans = Vec::with_capacity(compiled_rules.len());
        let mut names = RuleNames::default();
        for (meta, rule) in metas.iter().zip(compiled_rules.iter()) {
            names.add(meta.id, rule);
            match rule {
                CompiledRule::Search { formula } => {
                    let (fplan, _) = builder.compile_formula(formula, false);
                    rule_plans.push(CompiledRulePlan::Search { formula: fplan });
                }
                CompiledRule::Taint {
                    sources,
                    sanitizers,
                    sinks,
                } => {
                    let compile_clauses = |b: &mut PlanBuilder, clauses: &[CompiledTaintClause]| {
                        clauses
                            .iter()
                            .map(|c| {
                                let (fplan, _) = b.compile_formula(&c.formula, false);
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
                    let mut indirect_hints = Vec::new();
                    for &lang in &meta.languages {
                        for sink in sinks {
                            let mut raw_hints = Vec::new();
                            collect_raw_indirect_sink_hints(&sink.formula, lang, &mut raw_hints);
                            for rh in raw_hints {
                                let mut inside_groups = Vec::new();
                                for inside_group in rh.insides {
                                    if let Some(pat) =
                                        inside_group.iter().find(|p| p.language == lang)
                                    {
                                        let (pat_id, _) = builder.intern_pattern(pat);
                                        inside_groups.push(pat_id);
                                    }
                                }
                                indirect_hints.push(CompiledIndirectHint {
                                    language: lang,
                                    call: rh.call,
                                    focus_arg_index: rh.focus_arg_index,
                                    excluded_calls: rh.excluded_calls,
                                    inside_groups,
                                });
                            }
                        }
                    }
                    rule_plans.push(CompiledRulePlan::Taint {
                        sources: srcs,
                        sanitizers: sans,
                        sinks: snks,
                        indirect_hints,
                    });
                }
            }
        }
        builder.finish(rule_plans, names)
    }

    /// The buckets of calls to `callee`, by what is written there and by what is imported.
    pub(crate) fn callee_buckets(
        &self,
        ast: &NormalizedAst,
        callee: AstNodeId,
        out: &mut Vec<CallBucketId>,
    ) {
        let token = |id: AstNodeId| self.token_id(callee_name(ast, id));
        let node = ast.node(callee);
        if node.kind == AstNodeKind::Identifier
            && let Some(name) = token(callee)
        {
            out.extend(self.ident_callees.get(&name));
        }
        if node.kind == AstNodeKind::Attribute
            && let [base, attribute] = *ast.child_ids(callee)
            && ast.node(attribute).kind == AstNodeKind::Identifier
            && let Some(attribute) = token(attribute)
        {
            out.extend(self.attr_callees.get(&attribute));
            if ast.node(base).kind == AstNodeKind::Identifier {
                let written = self.token_id(ast.node_text(base));
                let imported = ast
                    .names
                    .of(base)
                    .map(|found| found.name)
                    .filter(|&name| ast.names.parent(name).is_none())
                    .filter_map(|name| self.token_id(ast.names.last_part(name)));
                for base in written.into_iter().chain(imported) {
                    out.extend(self.qualified_callees.get(&(base, attribute)));
                }
            }
        }
        for name in ast.names.of(callee).map(|found| found.name) {
            let Some(last) = self.token_id(ast.names.last_part(name)) else {
                continue;
            };
            let Some(parent) = ast.names.parent(name) else {
                out.extend(self.ident_callees.get(&last));
                continue;
            };
            out.extend(self.attr_callees.get(&last));
            if ast.names.parent(parent).is_none()
                && let Some(base) = self.token_id(ast.names.last_part(parent))
            {
                out.extend(self.qualified_callees.get(&(base, last)));
            }
        }
    }

    #[inline]
    pub(crate) fn token_id(&self, text: &str) -> Option<u32> {
        self.token_map.get(text).copied()
    }

    /// See [`crate::CompiledRuleSet::may_find`]. This is the matcher's own quick filter, asked
    /// before the text is parsed. Indirect sinks, which it leaves out, exist only in C.
    pub(crate) fn may_find(
        &self,
        language: LanguageId,
        words: &FxHashSet<&str>,
        asked: impl Fn(usize) -> bool,
    ) -> bool {
        let mut present = TokenBitSet::new(self.token_words);
        for (token, &id) in &self.token_map {
            let is_word = token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !is_word || words.contains(token.as_str()) {
                present.set(id);
            }
        }
        let can = |pattern: &PatternRef| {
            let required = &self.patterns[pattern.pattern_id.0 as usize].required_tokens;
            pattern.language == language && required.is_subset_of(&present)
        };
        let mut rules = self.rules.iter().enumerate();
        rules.any(|(at, rule)| {
            asked(at)
                && match rule {
                    CompiledRulePlan::Search { formula } => may_match(formula, &can),
                    CompiledRulePlan::Taint {
                        sources,
                        sanitizers,
                        sinks,
                        ..
                    } => {
                        let mut clauses = sources.iter().chain(sanitizers).chain(sinks);
                        clauses.any(|clause| may_match(&clause.formula, &can))
                    }
                }
        })
    }
}

/// Whether a formula could match if each pattern did where it `can`.
fn may_match(formula: &CompiledFormulaPlan, can: &dyn Fn(&PatternRef) -> bool) -> bool {
    match formula {
        CompiledFormulaPlan::Pattern { patterns, .. } => patterns.iter().any(can),
        CompiledFormulaPlan::Either { alternatives, .. } => alternatives
            .iter()
            .any(|(formula, _)| may_match(formula, can)),
        CompiledFormulaPlan::Conjunction {
            positives, insides, ..
        } => {
            positives.iter().all(|(formula, _)| may_match(formula, can))
                && insides.iter().all(|patterns| patterns.iter().any(can))
        }
    }
}

/// The name a call bucket is keyed by: `f` for a call of `f<T>`.
fn callee_name(ast: &NormalizedAst, id: AstNodeId) -> &str {
    let text = ast.node_text(id);
    if is_template_name(ast, text) {
        template_base(text)
    } else {
        text
    }
}
