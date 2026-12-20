use crate::ParseLimits;
use crate::parser_pool::with_parser;
use octo_core::{
    AstNode, AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, ContainerKind, FileId,
    HoleKind, IncompleteCode, IncompleteSiteKey, JumpKind, LanguageId, LiteralKind, LoopKind,
    NormalizedAst, PatternHole,
};
use rustc_hash::FxHashMap;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tree_sitter::{Node, ParseOptions, ParseState, Point, TreeCursor};

/// Output of single-pass file parsing and lowering.
///
/// Contains only `'static`, `Send + Sync` IR types; `tree_sitter::Tree` is dropped before return.
#[derive(Clone, Debug)]
pub struct LoweredFile {
    pub ast: NormalizedAst,
    pub incomplete: Vec<IncompleteSiteKey>,
    pub cancelled: bool,
    pub timed_out: bool,
}

/// Parses and lowers a Python source file in one `TreeCursor` pass into a `'static` [`NormalizedAst`].
pub(crate) fn parse_and_lower_python(
    file_id: FileId,
    text: Arc<str>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let mut cancelled = false;
    let mut timed_out = false;
    let bytes = text.as_bytes();
    let deadline = limits.deadline;
    let cancel = limits.cancel;

    let parse_res = with_parser(LanguageId::Python, |parser| {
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
            .ok_or_else(|| "tree-sitter-python failed to produce a syntax tree".to_string())
    });

    match parse_res {
        Ok(tree) => lower_python_tree(file_id, text, tree.root_node(), None, limits),
        Err(_err) => {
            let len = text.len().min(u32::MAX as usize) as u32;
            let incomplete = if cancelled {
                Vec::new()
            } else if timed_out {
                vec![IncompleteSiteKey::new(
                    file_id,
                    ByteSpan::new(0, len),
                    IncompleteCode::FileTimeoutExceeded,
                    None,
                )]
            } else {
                vec![IncompleteSiteKey::new(
                    file_id,
                    ByteSpan::new(0, len),
                    IncompleteCode::SyntaxParseError,
                    None,
                )]
            };
            LoweredFile {
                ast: NormalizedAst::empty(file_id, LanguageId::Python, text),
                incomplete,
                cancelled,
                timed_out,
            }
        }
    }
}

/// Lowers an already-parsed Python pattern CST using rewritten placeholder spans.
pub(crate) fn lower_python_pattern_tree(
    rewritten_text: Arc<str>,
    root: Node<'_>,
    holes: &[PatternHole],
) -> NormalizedAst {
    let mut hole_map: FxHashMap<ByteSpan, (u32, HoleKind)> =
        FxHashMap::with_capacity_and_hasher(holes.len(), Default::default());
    for hole in holes {
        hole_map.insert(hole.rewritten_span, (hole.id, hole.kind.as_hole_kind()));
    }
    let limits = ParseLimits::default();
    lower_python_tree(FileId(0), rewritten_text, root, Some(&hole_map), &limits).ast
}

struct Lowerer<'h, 'l> {
    file_id: FileId,
    nodes: Vec<AstNode>,
    children_buf: Vec<AstNodeId>,
    hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
    limits: &'l ParseLimits<'l>,
    incomplete: Vec<IncompleteSiteKey>,
    saw_syntax_error: bool,
    node_budget_exceeded: bool,
    cancelled: bool,
    timed_out: bool,
    steps: u32,
}

impl<'h, 'l> Lowerer<'h, 'l> {
    fn new(
        file_id: FileId,
        hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
        limits: &'l ParseLimits<'l>,
        node_cap: usize,
    ) -> Self {
        Self {
            file_id,
            nodes: Vec::with_capacity(node_cap),
            children_buf: Vec::with_capacity(node_cap),
            hole_map,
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
                self.incomplete.push(IncompleteSiteKey::new(
                    self.file_id,
                    span,
                    IncompleteCode::FileTimeoutExceeded,
                    None,
                ));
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
            self.incomplete.push(IncompleteSiteKey::new(
                self.file_id,
                span,
                IncompleteCode::SyntaxNodeBudgetExceeded,
                None,
            ));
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

    #[inline]
    fn record_syntax_error(&mut self, span: ByteSpan) {
        self.saw_syntax_error = true;
        self.incomplete.push(IncompleteSiteKey::new(
            self.file_id,
            span,
            IncompleteCode::SyntaxParseError,
            None,
        ));
    }

    #[inline]
    fn record_unsupported(&mut self, span: ByteSpan) {
        self.incomplete.push(IncompleteSiteKey::new(
            self.file_id,
            span,
            IncompleteCode::UnsupportedLanguageConstruct,
            None,
        ));
    }

    /// Lowers the node currently pointed to by `cursor`, appending 0, 1, or more
    /// resulting `AstNodeId`s into `out` (flattened for transparent wrappers like
    /// `argument_list`, `parenthesized_expression`, or `expression_statement` around assigns/holes).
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
            self.incomplete.push(IncompleteSiteKey::new(
                self.file_id,
                span,
                IncompleteCode::SyntaxDepthLimitExceeded,
                None,
            ));
            return;
        }

        if node.is_missing() {
            if !self.has_node_budget(span) {
                return;
            }
            self.record_syntax_error(span);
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
            self.record_syntax_error(span);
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

        // Check pattern hole substitution before standard identifier lowering.
        if kind_str == "identifier"
            && let Some(hm) = self.hole_map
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

        // Transparent wrapper nodes that do not add structural meaning.
        if kind_str == "parenthesized_expression" || kind_str == "argument_list" {
            self.lower_children(cursor, parent, depth + 1, out);
            return;
        }

        // Expression statements: unwrap assigns, augmented assigns, yields, and pattern statement ellipses directly.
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
                        | AstNodeKind::Yield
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
                // Keep already-lowered children attached to `parent` rather than orphaning them.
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

        // Plain Python strings vs f-strings (single pass: preserve static segments when interpolated).
        if kind_str == "string" || kind_str == "concatenated_string" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::FormatString,
                span,
                Some(parent),
                AstNodeDetail::Literal(LiteralKind::String),
            );
            let mut kids = Vec::new();
            let mut has_interp = false;
            self.lower_string_children(cursor, id, depth + 1, &mut kids, &mut has_interp);
            if !has_interp
                && kids
                    .iter()
                    .all(|&k| self.nodes[k.0 as usize].kind == AstNodeKind::Literal)
            {
                // Roll back pure static content children so plain strings remain compact leaves,
                // even if node budget / timeout / cancellation triggered mid-string.
                let keep_len = id.0 as usize + 1;
                self.nodes.truncate(keep_len);
                self.nodes[id.0 as usize].kind = AstNodeKind::Literal;
            } else {
                self.set_children(id, &kids);
            }
            out.push(id);
            return;
        }

        // Chained comparisons: preserve every operator token as a leaf `Operator` child.
        if kind_str == "comparison_operator" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::Compare,
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            let mut kids = Vec::new();
            if cursor.goto_first_child() {
                loop {
                    let child = cursor.node();
                    if !child.is_named() {
                        if child.kind() != "comment" {
                            let cspan = node_span(child);
                            if !self.has_node_budget(cspan) {
                                break;
                            }
                            let op_id = self.push_node(
                                AstNodeKind::Operator,
                                cspan,
                                Some(id),
                                AstNodeDetail::None,
                            );
                            kids.push(op_id);
                        }
                    } else {
                        self.lower_current(cursor, id, depth + 1, &mut kids);
                    }
                    if self.aborted() {
                        break;
                    }
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
                cursor.goto_parent();
            }
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // Single-operator expressions: capture unnamed operator token span for structural equality.
        if matches!(
            kind_str,
            "binary_operator"
                | "boolean_operator"
                | "unary_operator"
                | "not_operator"
                | "augmented_assignment"
        ) {
            if !self.has_node_budget(span) {
                return;
            }
            let ast_kind = match kind_str {
                "binary_operator" => AstNodeKind::BinaryOp,
                "boolean_operator" => AstNodeKind::BoolOp,
                "unary_operator" | "not_operator" => AstNodeKind::UnaryOp,
                "augmented_assignment" => AstNodeKind::AugAssign,
                _ => unreachable!(),
            };
            let id = self.push_node(ast_kind, span, Some(parent), AstNodeDetail::None);
            let mut kids = Vec::new();
            let mut first_op: Option<ByteSpan> = None;
            if cursor.goto_first_child() {
                loop {
                    let child = cursor.node();
                    if !child.is_named() {
                        if child.kind() != "comment" && first_op.is_none() {
                            first_op = Some(node_span(child));
                        }
                    } else {
                        self.lower_current(cursor, id, depth + 1, &mut kids);
                    }
                    if self.aborted() {
                        break;
                    }
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
                cursor.goto_parent();
            }
            if let Some(op_span) = first_op {
                self.nodes[id.0 as usize].op_span = op_span;
            }
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        let (ast_kind, detail) = match classify_python_kind(kind_str) {
            Some(pair) => pair,
            None => {
                if !self.has_node_budget(span) {
                    return;
                }
                // Unmodeled construct: emit PrecisionTierGap and preserve children so nested patterns remain visible.
                self.record_unsupported(span);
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

        // Leaf nodes do not need child recursion.
        if matches!(ast_kind, AstNodeKind::Identifier | AstNodeKind::Literal) {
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

    fn lower_string_children(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        depth: u32,
        out: &mut Vec<AstNodeId>,
        has_interp: &mut bool,
    ) {
        if cursor.goto_first_child() {
            loop {
                if self.aborted() {
                    break;
                }
                let child = cursor.node();
                let ck = child.kind();
                if ck == "interpolation" {
                    *has_interp = true;
                    self.lower_current(cursor, parent, depth + 1, out);
                } else if ck == "string_content" || ck == "escape_sequence" {
                    let cspan = node_span(child);
                    if !self.has_node_budget(cspan) {
                        break;
                    }
                    let seg_id = self.push_node(
                        AstNodeKind::Literal,
                        cspan,
                        Some(parent),
                        AstNodeDetail::Literal(LiteralKind::String),
                    );
                    out.push(seg_id);
                } else if ck == "string" {
                    self.lower_string_children(cursor, parent, depth + 1, out, has_interp);
                } else if child.is_error() || child.is_missing() {
                    self.lower_current(cursor, parent, depth + 1, out);
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }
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

fn lower_python_tree(
    file_id: FileId,
    text: Arc<str>,
    root: Node<'_>,
    hole_map: Option<&FxHashMap<ByteSpan, (u32, HoleKind)>>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let est_nodes = root
        .descendant_count()
        .min(limits.max_syntax_nodes as usize)
        .min(65_536);
    let mut lowerer = Lowerer::new(file_id, hole_map, limits, est_nodes);
    let root_span = node_span(root);
    let root_id = lowerer.push_node(AstNodeKind::Module, root_span, None, AstNodeDetail::None);

    let mut cursor = root.walk();
    let mut kids = Vec::new();
    lowerer.lower_children(&mut cursor, root_id, 1, &mut kids);
    lowerer.set_children(root_id, &kids);

    if root.has_error() && !lowerer.saw_syntax_error && !lowerer.cancelled && !lowerer.timed_out {
        lowerer.record_syntax_error(root_span);
    }

    LoweredFile {
        ast: NormalizedAst {
            file: file_id,
            language: LanguageId::Python,
            text,
            nodes: lowerer.nodes,
            children: lowerer.children_buf,
            root: root_id,
        },
        incomplete: lowerer.incomplete,
        cancelled: lowerer.cancelled,
        timed_out: lowerer.timed_out,
    }
}

#[inline]
fn node_span(node: Node<'_>) -> ByteSpan {
    ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

fn classify_python_kind(kind: &str) -> Option<(AstNodeKind, AstNodeDetail)> {
    Some(match kind {
        "module" => (AstNodeKind::Module, AstNodeDetail::None),
        "block" => (AstNodeKind::Block, AstNodeDetail::None),
        "function_definition" => (AstNodeKind::FunctionDef, AstNodeDetail::None),
        "parameters" => (AstNodeKind::Parameters, AstNodeDetail::None),
        "default_parameter"
        | "typed_parameter"
        | "typed_default_parameter"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "keyword_separator"
        | "positional_separator" => (AstNodeKind::Parameter, AstNodeDetail::None),
        "class_definition" => (AstNodeKind::ClassDef, AstNodeDetail::None),
        "decorated_definition" => (AstNodeKind::Decorated, AstNodeDetail::None),
        "decorator" => (AstNodeKind::ExprStmt, AstNodeDetail::Decorator),
        "call" => (AstNodeKind::Call, AstNodeDetail::None),
        "keyword_argument" => (AstNodeKind::KeywordArg, AstNodeDetail::None),
        "attribute" => (AstNodeKind::Attribute, AstNodeDetail::None),
        "subscript" => (AstNodeKind::Subscript, AstNodeDetail::None),
        "slice" => (AstNodeKind::Slice, AstNodeDetail::None),
        "assignment" => (AstNodeKind::Assign, AstNodeDetail::None),
        "return_statement" => (AstNodeKind::Return, AstNodeDetail::None),
        "raise_statement" => (AstNodeKind::Raise, AstNodeDetail::None),
        "assert_statement" => (AstNodeKind::Assert, AstNodeDetail::None),
        "delete_statement" => (AstNodeKind::Delete, AstNodeDetail::None),
        "pass_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Pass),
        ),
        "break_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Break),
        ),
        "continue_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Continue),
        ),
        "global_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Global),
        ),
        "nonlocal_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Nonlocal),
        ),
        "if_statement" => (AstNodeKind::If, AstNodeDetail::None),
        "elif_clause" => (AstNodeKind::Else, AstNodeDetail::Clause(ClauseKind::Elif)),
        "else_clause" => (AstNodeKind::Else, AstNodeDetail::Clause(ClauseKind::Else)),
        "for_statement" => (AstNodeKind::Loop, AstNodeDetail::Loop(LoopKind::For)),
        "while_statement" => (AstNodeKind::Loop, AstNodeDetail::Loop(LoopKind::While)),
        "try_statement" => (AstNodeKind::Try, AstNodeDetail::None),
        "except_clause" | "except_group_clause" => (AstNodeKind::Except, AstNodeDetail::None),
        "finally_clause" => (AstNodeKind::Finally, AstNodeDetail::None),
        "with_statement" | "with_clause" | "with_item" => (AstNodeKind::With, AstNodeDetail::None),
        "import_statement"
        | "import_from_statement"
        | "future_import_statement"
        | "aliased_import"
        | "dotted_name"
        | "relative_import"
        | "wildcard_import"
        | "import_prefix" => (AstNodeKind::Import, AstNodeDetail::None),
        "conditional_expression" => (AstNodeKind::Conditional, AstNodeDetail::None),
        "named_expression" => (AstNodeKind::NamedExpr, AstNodeDetail::None),
        "await" => (AstNodeKind::Await, AstNodeDetail::None),
        "yield" => (AstNodeKind::Yield, AstNodeDetail::None),
        "lambda" | "lambda_parameters" => (AstNodeKind::Lambda, AstNodeDetail::None),
        "list_comprehension"
        | "dictionary_comprehension"
        | "set_comprehension"
        | "generator_expression" => (AstNodeKind::Comprehension, AstNodeDetail::None),
        "for_in_clause" => (
            AstNodeKind::Comprehension,
            AstNodeDetail::Clause(ClauseKind::ForIn),
        ),
        "if_clause" => (
            AstNodeKind::Comprehension,
            AstNodeDetail::Clause(ClauseKind::IfFilter),
        ),
        "interpolation" | "format_specifier" | "type_conversion" => {
            (AstNodeKind::FormatInterpolation, AstNodeDetail::None)
        }
        "identifier" => (AstNodeKind::Identifier, AstNodeDetail::None),
        "integer" | "float" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::Number),
        ),
        "true" | "false" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::Bool),
        ),
        "none" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::None),
        ),
        "ellipsis" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::Ellipsis),
        ),
        "list" | "list_pattern" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::List),
        ),
        "tuple" | "expression_list" | "pattern_list" | "tuple_pattern" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Tuple),
        ),
        "dictionary" | "dict_pattern" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Dict),
        ),
        "set" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Set),
        ),
        "pair" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Pair),
        ),
        "list_splat" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::ListSplat),
        ),
        "dictionary_splat" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::DictSplat),
        ),
        "as_pattern" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::AsPattern),
        ),
        "as_pattern_target" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::AsTarget),
        ),
        "type" | "chevron" | "exec_statement" | "print_statement" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Other),
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    fn collect_py_files(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    collect_py_files(&p, out);
                } else if p.extension().and_then(|e| e.to_str()) == Some("py") {
                    out.push(p);
                }
            }
        }
    }

    #[test]
    #[ignore = "Django-scale substrate microbenchmark (set OCTO_BENCH_DJANGO path)"]
    fn bench_normalized_ast_vs_flat_cst_cursor() {
        let root = std::env::var("OCTO_BENCH_DJANGO")
            .unwrap_or_else(|_| "/tmp/octo-bench-django".to_string());
        let mut files = Vec::new();
        collect_py_files(Path::new(&root), &mut files);
        files.sort();
        let sources: Vec<Arc<str>> = files
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .map(Arc::<str>::from)
            .collect();
        assert!(!sources.is_empty(), "no Python files found in {root}");
        let total_bytes: usize = sources.iter().map(|s| s.len()).sum();

        // 1. Parse only
        let t0 = Instant::now();
        let mut raw_trees = Vec::with_capacity(sources.len());
        for src in &sources {
            let tree = with_parser(LanguageId::Python, |p| {
                p.parse(src.as_bytes(), None)
                    .ok_or_else(|| "parse failed".to_string())
            })
            .unwrap();
            raw_trees.push(tree);
        }
        let parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // 2. Flat CST cursor walk over already-parsed trees (collecting (kind_id, start, end))
        #[derive(Copy, Clone)]
        #[allow(dead_code)]
        struct FlatCstEntry {
            kind_id: u16,
            start: u32,
            end: u32,
        }
        let t1 = Instant::now();
        let mut cst_nodes = 0usize;
        let mut cst_bytes = 0usize;
        let mut call_like_cst = 0usize;
        let mut cst_buf: Vec<FlatCstEntry> = Vec::new();
        for tree in &raw_trees {
            cst_buf.clear();
            let mut cursor = tree.walk();
            'walk: loop {
                let n = cursor.node();
                if n.is_named() {
                    cst_buf.push(FlatCstEntry {
                        kind_id: n.kind_id(),
                        start: n.start_byte() as u32,
                        end: n.end_byte() as u32,
                    });
                    if n.kind() == "call" {
                        call_like_cst += 1;
                    }
                }
                if cursor.goto_first_child() {
                    continue;
                }
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        break 'walk;
                    }
                }
            }
            cst_nodes += cst_buf.len();
            cst_bytes += cst_buf.len() * std::mem::size_of::<FlatCstEntry>();
        }
        let cst_walk_ms = t1.elapsed().as_secs_f64() * 1000.0;

        // 3. Re-walk CST cursor directly (second pass, simulating per-file matching traversal)
        let t2 = Instant::now();
        let mut cst_pass2_calls = 0usize;
        for tree in &raw_trees {
            let mut cursor = tree.walk();
            'walk: loop {
                let n = cursor.node();
                if n.is_named() && n.kind() == "call" {
                    cst_pass2_calls += 1;
                }
                if cursor.goto_first_child() {
                    continue;
                }
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        break 'walk;
                    }
                }
            }
        }
        let cst_rescan_ms = t2.elapsed().as_secs_f64() * 1000.0;

        // 4. Lower parsed trees into NormalizedAst
        let limits = ParseLimits::default();
        let t3 = Instant::now();
        let mut ast_nodes = 0usize;
        let mut ast_bytes = 0usize;
        let mut ast_calls = 0usize;
        let mut ast_buf_ms = 0.0f64;
        for (i, (tree, src)) in raw_trees.iter().zip(sources.iter()).enumerate() {
            let lowered = lower_python_tree(
                FileId(i as u32),
                Arc::clone(src),
                tree.root_node(),
                None,
                &limits,
            );
            ast_nodes += lowered.ast.nodes.len();
            ast_bytes += lowered.ast.nodes.len() * std::mem::size_of::<AstNode>()
                + lowered.ast.children.len() * std::mem::size_of::<AstNodeId>();
            let ts = Instant::now();
            for n in &lowered.ast.nodes {
                if n.kind == AstNodeKind::Call {
                    ast_calls += 1;
                }
            }
            ast_buf_ms += ts.elapsed().as_secs_f64() * 1000.0;
        }
        let lower_total_ms = t3.elapsed().as_secs_f64() * 1000.0;
        let lower_only_ms = lower_total_ms - ast_buf_ms;

        println!(
            "files={} total_bytes={} parse_ms={:.1} \
             cst_flat_build_ms={:.1} cst_nodes={} cst_bytes={} cst_rescan_ms={:.1} cst_calls={} \
             norm_lower_ms={:.1} norm_nodes={} norm_bytes={} norm_scan_ms={:.1} norm_calls={}",
            sources.len(),
            total_bytes,
            parse_ms,
            cst_walk_ms,
            cst_nodes,
            cst_bytes,
            cst_rescan_ms,
            call_like_cst,
            lower_only_ms,
            ast_nodes,
            ast_bytes,
            ast_buf_ms,
            ast_calls,
        );
        assert_eq!(call_like_cst, cst_pass2_calls);
        assert_eq!(call_like_cst, ast_calls);
    }
}
