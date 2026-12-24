//! Single-pass `tree-sitter-c` (0.24.2) CST lowering into `NormalizedAst` (ADR 0004).
//!
//! Handles both the original unpreprocessed view (for `mode: search` rules) and the
//! bounded preprocessed view with `SpanMap` + `ExpansionTable` provenance (for `mode: taint`
//! specs and `FunctionCfg` lowering).

use crate::IncludeFacts;
use crate::LoweredFile;
use crate::ParseLimits;
use crate::c_preproc::{PreprocConfig, preprocess_c};
use crate::parser_pool::with_parser;
use octo_core::{
    AstNode, AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, ContainerKind,
    ExpansionTable, FileId, HoleKind, ImportedNames, IncompleteCode, IncompleteSiteKey, JumpKind,
    LanguageId, LiteralKind, LoopKind, NormalizedAst, PatternHole, SpanMap,
};
use rustc_hash::FxHashMap;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tree_sitter::{Node, ParseOptions, ParseState, Point, TreeCursor};

/// Parses and lowers unpreprocessed C source into `NormalizedAst` (`OriginalView`).
pub(crate) fn parse_and_lower_c_original(
    file_id: FileId,
    text: Arc<str>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    parse_and_lower_c_buffer(file_id, text, None, None, limits)
}

/// Runs bounded C preprocessing and lowers the expanded buffer into `NormalizedAst`
/// with binary-searchable `SpanMap` and `ExpansionTable` provenance (`AnalysisView`).
///
/// The `tree_sitter::Tree` is dropped immediately before returning.
pub(crate) fn preprocess_and_lower_c(
    file_id: FileId,
    file_path: Option<&Path>,
    text: &str,
    config: &PreprocConfig,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let mut c_cfg = config.clone();
    let user_set_cplusplus = c_cfg.defines.iter().any(|(k, _)| k == "__cplusplus")
        || c_cfg.undefines.iter().any(|u| u == "__cplusplus");
    if !user_set_cplusplus {
        c_cfg.undefines.push("__cplusplus".to_string());
    }
    let pp = preprocess_c(file_id, file_path, text, &c_cfg);
    let mut lowered = parse_and_lower_c_buffer(
        file_id,
        pp.expanded,
        Some(pp.span_map),
        Some(pp.expansions),
        limits,
    );
    lowered.included_headers = pp.included_headers;
    lowered.include_facts = pp.include_facts;
    // Combine preprocessor diagnostics (already in original UTF-8 coordinates) with parse diagnostics.
    let mut combined = pp.incomplete;
    combined.extend(lowered.incomplete);
    lowered.incomplete = combined;
    lowered
}

fn parse_and_lower_c_buffer(
    file_id: FileId,
    text: Arc<str>,
    span_map: Option<Arc<SpanMap>>,
    expansions: Option<Arc<ExpansionTable>>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let mut cancelled = false;
    let mut timed_out = false;
    let bytes = text.as_bytes();
    let deadline = limits.deadline;
    let cancel = limits.cancel;

    let parse_res = with_parser(LanguageId::C, |parser| {
        let mut read_cb = |byte_offset: usize, _position: Point| -> &[u8] {
            bytes.get(byte_offset..).unwrap_or(&[])
        };
        let mut progress_cb = |_state: &ParseState| -> ControlFlow<()> {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                cancelled = true;
                return ControlFlow::Break(());
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                timed_out = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };
        let opts = ParseOptions::new().progress_callback(&mut progress_cb);
        parser
            .parse_with_options(&mut read_cb, None, Some(opts))
            .ok_or_else(|| "tree-sitter-c failed to produce a syntax tree".to_string())
    });

    match parse_res {
        Ok(tree) => lower_c_tree(
            file_id,
            text,
            tree.root_node(),
            None,
            span_map,
            expansions,
            limits,
        ),
        Err(_err) => {
            let len = text.len().min(u32::MAX as usize) as u32;
            let orig = match &span_map {
                Some(sm) => sm.resolve_span(ByteSpan::new(0, len), file_id),
                None => octo_core::OriginSpan::direct(file_id, ByteSpan::new(0, len)),
            };
            let incomplete = if cancelled {
                Vec::new()
            } else if timed_out {
                vec![IncompleteSiteKey::new(
                    orig.file,
                    orig.range,
                    IncompleteCode::FileTimeoutExceeded,
                    None,
                )]
            } else {
                vec![IncompleteSiteKey::new(
                    orig.file,
                    orig.range,
                    IncompleteCode::SyntaxParseError,
                    None,
                )]
            };
            let mut ast = NormalizedAst::empty(file_id, LanguageId::C, text);
            ast.span_map = span_map;
            ast.expansions = expansions;
            LoweredFile {
                ast,
                incomplete,
                included_headers: Vec::new(),
                include_facts: IncludeFacts::default(),
                imports: None,
                cancelled,
                timed_out,
            }
        }
    }
}

/// Lowers an already-parsed C pattern CST (optionally extracting statements out of a synthetic
/// wrapper `compound_statement`) using rewritten placeholder spans.
pub(crate) fn lower_c_pattern_tree(
    rewritten_text: Arc<str>,
    target_root: Node<'_>,
    holes: &[PatternHole],
    unwrap_compound: bool,
) -> NormalizedAst {
    let mut hole_map: FxHashMap<ByteSpan, (u32, HoleKind)> =
        FxHashMap::with_capacity_and_hasher(holes.len(), Default::default());
    for hole in holes {
        hole_map.insert(hole.rewritten_span, (hole.id, hole.kind.as_hole_kind()));
    }
    let limits = ParseLimits::default();
    let est_nodes = target_root.descendant_count().min(4_096);
    let mut lowerer = CLowerer::new(FileId(0), Some(&hole_map), None, &limits, est_nodes);
    let root_span = node_span(target_root);
    let root_id = lowerer.push_node(AstNodeKind::Module, root_span, None, AstNodeDetail::None);

    let mut cursor = target_root.walk();
    let mut kids = Vec::new();
    if (unwrap_compound && target_root.kind() == "compound_statement")
        || target_root.kind() == "translation_unit"
    {
        lowerer.lower_children(&mut cursor, root_id, 1, &mut kids);
    } else {
        lowerer.lower_current(&mut cursor, root_id, 1, &mut kids);
    }
    lowerer.set_children(root_id, &kids);

    NormalizedAst {
        file: FileId(0),
        language: LanguageId::C,
        text: rewritten_text,
        nodes: lowerer.nodes,
        children: lowerer.children_buf,
        root: root_id,
        span_map: None,
        expansions: None,
        names: ImportedNames::default(),
    }
}

struct CLowerer<'h, 's, 'l> {
    file_id: FileId,
    nodes: Vec<AstNode>,
    children_buf: Vec<AstNodeId>,
    hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
    span_map: Option<&'s SpanMap>,
    limits: &'l ParseLimits<'l>,
    incomplete: Vec<IncompleteSiteKey>,
    saw_syntax_error: bool,
    node_budget_exceeded: bool,
    cancelled: bool,
    timed_out: bool,
    steps: u32,
}

impl<'h, 's, 'l> CLowerer<'h, 's, 'l> {
    fn new(
        file_id: FileId,
        hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
        span_map: Option<&'s SpanMap>,
        limits: &'l ParseLimits<'l>,
        node_cap: usize,
    ) -> Self {
        Self {
            file_id,
            nodes: Vec::with_capacity(node_cap),
            children_buf: Vec::with_capacity(node_cap),
            hole_map,
            span_map,
            limits,
            incomplete: Vec::new(),
            saw_syntax_error: false,
            node_budget_exceeded: false,
            cancelled: false,
            timed_out: false,
            steps: 0,
        }
    }

    #[inline]
    fn aborted(&self) -> bool {
        self.cancelled || self.timed_out || self.node_budget_exceeded
    }

    #[inline]
    fn record_site(&mut self, span: ByteSpan, code: IncompleteCode) {
        let origin = match self.span_map {
            Some(sm) => sm.resolve_span(span, self.file_id),
            None => octo_core::OriginSpan::direct(self.file_id, span),
        };
        self.incomplete.push(IncompleteSiteKey::new(
            origin.file,
            origin.range,
            code,
            None,
        ));
    }

    #[inline]
    fn check_abort(&mut self, span: ByteSpan) -> bool {
        if self.aborted() {
            return true;
        }
        self.steps = self.steps.wrapping_add(1);
        if (self.steps & 0xFF) == 0 {
            if self
                .limits
                .cancel
                .is_some_and(|c| c.load(Ordering::Relaxed))
            {
                self.cancelled = true;
                return true;
            }
            if self.limits.deadline.is_some_and(|d| Instant::now() >= d) {
                self.timed_out = true;
                self.record_site(span, IncompleteCode::FileTimeoutExceeded);
                return true;
            }
        }
        false
    }

    #[inline]
    fn has_node_budget(&mut self, span: ByteSpan) -> bool {
        if self.node_budget_exceeded {
            return false;
        }
        if self.nodes.len() >= self.limits.max_syntax_nodes as usize {
            self.node_budget_exceeded = true;
            self.record_site(span, IncompleteCode::SyntaxNodeBudgetExceeded);
            return false;
        }
        true
    }

    #[inline]
    fn push_node(
        &mut self,
        kind: AstNodeKind,
        span: ByteSpan,
        parent: Option<AstNodeId>,
        detail: AstNodeDetail,
    ) -> AstNodeId {
        let id = AstNodeId(self.nodes.len() as u32);
        let mut node = AstNode::new(kind, span, parent, 0, 0);
        node.detail = detail;
        self.nodes.push(node);
        id
    }

    #[inline]
    fn set_children(&mut self, id: AstNodeId, kids: &[AstNodeId]) {
        let start = self.children_buf.len() as u32;
        self.children_buf.extend_from_slice(kids);
        let node = &mut self.nodes[id.0 as usize];
        node.child_start = start;
        node.child_len = kids.len() as u32;
    }

    fn lower_current(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        depth: u32,
        out: &mut Vec<AstNodeId>,
    ) {
        let node = cursor.node();
        let span = node_span(node);

        if self.check_abort(span) {
            return;
        }
        if depth > self.limits.max_syntax_depth {
            self.record_site(span, IncompleteCode::SyntaxDepthLimitExceeded);
            return;
        }

        if node.is_missing() {
            if !self.has_node_budget(span) {
                return;
            }
            self.saw_syntax_error = true;
            self.record_site(span, IncompleteCode::SyntaxParseError);
            let id = self.push_node(
                AstNodeKind::Opaque(IncompleteCode::SyntaxParseError),
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            out.push(id);
            return;
        }

        if node.is_error() {
            if !self.has_node_budget(span) {
                return;
            }
            self.saw_syntax_error = true;
            self.record_site(span, IncompleteCode::SyntaxParseError);
            let id = self.push_node(
                AstNodeKind::Opaque(IncompleteCode::SyntaxParseError),
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            let mut kids = Vec::new();
            self.lower_children(cursor, id, depth + 1, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        let kind_str = node.kind();

        // Skip comments and unnamed punctuation tokens.
        if kind_str == "comment" || !node.is_named() {
            return;
        }

        // Check pattern hole substitution before ordinary identifier lowering.
        if let Some(hm) = self.hole_map
            && let Some(&(index, hole_kind)) = hm.get(&span)
        {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::Hole {
                    kind: hole_kind,
                    index,
                },
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            out.push(id);
            return;
        }

        // Transparent wrappers.
        if kind_str == "parenthesized_expression" || kind_str == "argument_list" {
            self.lower_children(cursor, parent, depth + 1, out);
            return;
        }

        // Expression statement: unwrap assigns, aug-assigns, and pattern statement ellipses directly.
        if kind_str == "expression_statement" {
            let mut inner = Vec::new();
            self.lower_children(cursor, parent, depth + 1, &mut inner);
            if inner.is_empty() {
                return;
            }
            if inner.len() == 1 {
                let first = self.nodes[inner[0].0 as usize].kind;
                if matches!(
                    first,
                    AstNodeKind::Assign
                        | AstNodeKind::AugAssign
                        | AstNodeKind::Hole {
                            kind: HoleKind::StatementEllipsis | HoleKind::Ellipsis,
                            ..
                        }
                ) {
                    out.push(inner[0]);
                    return;
                }
            }
            if !self.has_node_budget(span) {
                out.extend(inner);
                return;
            }
            let id = self.push_node(
                AstNodeKind::ExprStmt,
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            for &kid in &inner {
                self.nodes[kid.0 as usize].parent = Some(id);
            }
            self.set_children(id, &inner);
            out.push(id);
            return;
        }

        // Operator-bearing expressions: preserve exact operator token span (`=`, `+=`, `->`, `.`, `&`, `*`, etc.).
        if matches!(
            kind_str,
            "binary_expression"
                | "unary_expression"
                | "pointer_expression"
                | "update_expression"
                | "assignment_expression"
                | "field_expression"
        ) {
            if !self.has_node_budget(span) {
                return;
            }
            let op_node = node.child_by_field_name("operator");
            let op_span = op_node.map_or(ByteSpan::new(0, 0), node_span);
            let op_text = op_node.and_then(|n| {
                // Avoid slicing directly here; inspect kind of unnamed operator token.
                let k = n.kind();
                if k == "=" { Some("=") } else { None }
            });
            let ast_kind = match kind_str {
                "binary_expression" => AstNodeKind::BinaryOp,
                "unary_expression" | "pointer_expression" => AstNodeKind::UnaryOp,
                "update_expression" => AstNodeKind::AugAssign,
                "assignment_expression" => {
                    if op_text == Some("=") {
                        AstNodeKind::Assign
                    } else {
                        AstNodeKind::AugAssign
                    }
                }
                "field_expression" => AstNodeKind::Attribute,
                _ => unreachable!(),
            };
            let id = self.push_node(ast_kind, span, Some(parent), AstNodeDetail::None);
            self.nodes[id.0 as usize].op_span = op_span;
            let mut kids = Vec::new();
            self.lower_children(cursor, id, depth + 1, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // `for_statement`: normalize to 4 positional slots `[init, cond, update, body]` using
        // empty `ControlJump(Pass)` placeholders for omitted clauses so `c_cfg` is unambiguous.
        if kind_str == "for_statement" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::Loop,
                span,
                Some(parent),
                AstNodeDetail::Loop(LoopKind::For),
            );
            let mut kids = Vec::with_capacity(4);
            for field in ["initializer", "condition", "update", "body"] {
                if let Some(child_node) = node.child_by_field_name(field) {
                    let mut child_cursor = child_node.walk();
                    self.lower_current(&mut child_cursor, id, depth + 1, &mut kids);
                } else {
                    let ph = self.push_node(
                        AstNodeKind::ControlJump,
                        ByteSpan::new(span.start, span.start),
                        Some(id),
                        AstNodeDetail::Jump(JumpKind::Pass),
                    );
                    kids.push(ph);
                }
            }
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // `case_statement`: mark `case val:` vs `default:` cleanly via `ClauseKind`.
        if kind_str == "case_statement" {
            if !self.has_node_budget(span) {
                return;
            }
            let detail = if node.child_by_field_name("value").is_some() {
                AstNodeDetail::Clause(ClauseKind::Case)
            } else {
                AstNodeDetail::Clause(ClauseKind::Default)
            };
            let id = self.push_node(AstNodeKind::Case, span, Some(parent), detail);
            let mut kids = Vec::new();
            self.lower_children(cursor, id, depth + 1, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // Preprocessor directive nodes (seen only in unpreprocessed `OriginalView`).
        if kind_str.starts_with("preproc_") || kind_str == "system_lib_string" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::PreprocDirective,
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            let mut kids = Vec::new();
            self.lower_children(cursor, id, depth + 1, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // Leaf storage/type qualifier tokens (`static`, `extern`, `const`, `volatile`).
        if kind_str == "storage_class_specifier" || kind_str == "type_qualifier" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::Operator,
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            out.push(id);
            return;
        }

        let (ast_kind, detail) = match classify_c_kind(kind_str) {
            Some(pair) => pair,
            None => {
                if !self.has_node_budget(span) {
                    return;
                }
                self.record_site(span, IncompleteCode::UnsupportedLanguageConstruct);
                let id = self.push_node(
                    AstNodeKind::Opaque(IncompleteCode::UnsupportedLanguageConstruct),
                    span,
                    Some(parent),
                    AstNodeDetail::None,
                );
                let mut kids = Vec::new();
                self.lower_children(cursor, id, depth + 1, &mut kids);
                self.set_children(id, &kids);
                out.push(id);
                return;
            }
        };

        if !self.has_node_budget(span) {
            return;
        }

        if matches!(
            ast_kind,
            AstNodeKind::Identifier | AstNodeKind::Literal | AstNodeKind::Operator
        ) {
            let id = self.push_node(ast_kind, span, Some(parent), detail);
            out.push(id);
            return;
        }

        let id = self.push_node(ast_kind, span, Some(parent), detail);
        let mut kids = Vec::new();
        self.lower_children(cursor, id, depth + 1, &mut kids);
        self.set_children(id, &kids);
        out.push(id);
    }

    fn lower_children(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        depth: u32,
        out: &mut Vec<AstNodeId>,
    ) {
        if cursor.goto_first_child() {
            loop {
                if self.aborted() {
                    break;
                }
                self.lower_current(cursor, parent, depth, out);
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }
    }
}

fn lower_c_tree(
    file_id: FileId,
    text: Arc<str>,
    root: Node<'_>,
    hole_map: Option<&FxHashMap<ByteSpan, (u32, HoleKind)>>,
    span_map: Option<Arc<SpanMap>>,
    expansions: Option<Arc<ExpansionTable>>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let est_nodes = root
        .descendant_count()
        .min(limits.max_syntax_nodes as usize)
        .min(65_536);
    let mut lowerer = CLowerer::new(file_id, hole_map, span_map.as_deref(), limits, est_nodes);
    let root_span = node_span(root);
    let root_id = lowerer.push_node(AstNodeKind::Module, root_span, None, AstNodeDetail::None);

    let mut cursor = root.walk();
    let mut kids = Vec::new();
    lowerer.lower_children(&mut cursor, root_id, 1, &mut kids);
    lowerer.set_children(root_id, &kids);

    if root.has_error() && !lowerer.saw_syntax_error && !lowerer.cancelled && !lowerer.timed_out {
        lowerer.record_site(root_span, IncompleteCode::SyntaxParseError);
    }

    let incomplete = lowerer.incomplete;
    let cancelled = lowerer.cancelled;
    let timed_out = lowerer.timed_out;
    let nodes = lowerer.nodes;
    let children = lowerer.children_buf;
    // Note: `lowerer` is fully moved out above, releasing its borrow of `span_map`.

    LoweredFile {
        ast: NormalizedAst {
            file: file_id,
            language: LanguageId::C,
            text,
            nodes,
            children,
            root: root_id,
            span_map,
            expansions,
            names: ImportedNames::default(),
        },
        incomplete,
        included_headers: Vec::new(),
        include_facts: IncludeFacts::default(),
        imports: None,
        cancelled,
        timed_out,
    }
}

#[inline]
fn node_span(node: Node<'_>) -> ByteSpan {
    ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

fn classify_c_kind(kind: &str) -> Option<(AstNodeKind, AstNodeDetail)> {
    Some(match kind {
        "translation_unit" => (AstNodeKind::Module, AstNodeDetail::None),
        "compound_statement" => (AstNodeKind::Block, AstNodeDetail::None),
        "function_definition" => (AstNodeKind::FunctionDef, AstNodeDetail::None),
        "declaration" => (AstNodeKind::Declaration, AstNodeDetail::None),
        "init_declarator" => (AstNodeKind::Assign, AstNodeDetail::None),
        "parameter_list" => (AstNodeKind::Parameters, AstNodeDetail::None),
        "parameter_declaration" | "variadic_parameter" => {
            (AstNodeKind::Parameter, AstNodeDetail::None)
        }
        "call_expression" => (AstNodeKind::Call, AstNodeDetail::None),
        "subscript_expression" => (AstNodeKind::Subscript, AstNodeDetail::None),
        "cast_expression" => (AstNodeKind::Cast, AstNodeDetail::None),
        "conditional_expression" => (AstNodeKind::Conditional, AstNodeDetail::None),
        "return_statement" => (AstNodeKind::Return, AstNodeDetail::None),
        "break_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Break),
        ),
        "continue_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Continue),
        ),
        "if_statement" => (AstNodeKind::If, AstNodeDetail::None),
        "else_clause" => (AstNodeKind::Else, AstNodeDetail::Clause(ClauseKind::Else)),
        "while_statement" => (AstNodeKind::Loop, AstNodeDetail::Loop(LoopKind::While)),
        "do_statement" => (AstNodeKind::Loop, AstNodeDetail::Loop(LoopKind::DoWhile)),
        "switch_statement" => (AstNodeKind::Switch, AstNodeDetail::None),
        "labeled_statement" => (AstNodeKind::Label, AstNodeDetail::None),
        "goto_statement" => (AstNodeKind::Goto, AstNodeDetail::None),
        "sizeof_expression" | "alignof_expression" | "offsetof_expression" => {
            (AstNodeKind::UnaryOp, AstNodeDetail::None)
        }
        "comma_expression" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Tuple),
        ),
        "initializer_list" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::List),
        ),
        "initializer_pair" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Pair),
        ),
        "pointer_declarator" | "abstract_pointer_declarator" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::DeclPointer),
        ),
        "array_declarator" | "abstract_array_declarator" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::DeclArray),
        ),
        "function_declarator" | "abstract_function_declarator" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::DeclFn),
        ),
        "parenthesized_declarator" | "abstract_parenthesized_declarator" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::DeclParen),
        ),
        "field_declaration" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::StructField),
        ),
        "struct_specifier"
        | "union_specifier"
        | "enum_specifier"
        | "type_definition"
        | "type_descriptor"
        | "field_declaration_list"
        | "enumerator_list"
        | "enumerator"
        | "compound_literal_expression"
        | "field_designator"
        | "subscript_designator"
        | "bitfield_clause"
        | "attribute_specifier"
        | "attributed_statement"
        | "attributed_declarator"
        | "declaration_list"
        | "linkage_specification"
        | "extension_expression" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Other),
        ),
        "identifier"
        | "field_identifier"
        | "statement_identifier"
        | "type_identifier"
        | "primitive_type"
        | "sized_type_specifier" => (AstNodeKind::Identifier, AstNodeDetail::None),
        "string_literal" | "concatenated_string" | "char_literal" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::String),
        ),
        "number_literal" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::Number),
        ),
        "true" | "false" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::Bool),
        ),
        "null" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::None),
        ),
        _ => return None,
    })
}

/// What the value of a `sizeof`, `alignof` or `offsetof` expression is computed from, or `None`
/// when `id` is another expression. It is a property of a type, so the operand is not evaluated
/// and its value plays no part. The one exception is the bounds of a variable-length array type,
/// as in `sizeof(int[n])`.
pub(crate) fn type_property_inputs(ast: &NormalizedAst, id: AstNodeId) -> Option<Vec<AstNodeId>> {
    // The spellings the C and C++ grammars accept. All other unary operators are lowered from
    // nodes that start with a symbol, `not` or `compl`.
    const OTHERS: [&str; 5] = ["alignof", "_Alignof", "_alignof", "__alignof", "offsetof"];
    let text = ast.node_text(id);
    let is_sizeof = text.starts_with("sizeof");
    if ast.node(id).kind != AstNodeKind::UnaryOp
        || !(is_sizeof || OTHERS.iter().any(|name| text.starts_with(name)))
    {
        return None;
    }
    let mut bounds = Vec::new();
    if is_sizeof {
        let declarators = ast.child_ids(id).iter().flat_map(|&ty| ast.child_ids(ty));
        for &declarator in declarators {
            collect_array_bounds(ast, declarator, &mut bounds);
        }
    }
    Some(bounds)
}

/// Adds the bounds of every array type that the declarator `id` builds to `out`.
fn collect_array_bounds(ast: &NormalizedAst, id: AstNodeId, out: &mut Vec<AstNodeId>) {
    use ContainerKind::{DeclArray, DeclFn, DeclParen, DeclPointer};
    let AstNodeDetail::Container(kind @ (DeclArray | DeclFn | DeclParen | DeclPointer)) =
        ast.node(id).detail
    else {
        return;
    };
    for &child in ast.child_ids(id) {
        let is_type = matches!(
            ast.node(child).detail,
            AstNodeDetail::Container(DeclArray | DeclFn | DeclParen | DeclPointer)
        );
        if is_type {
            collect_array_bounds(ast, child, out);
        } else if kind == DeclArray {
            out.push(child);
        }
    }
}
