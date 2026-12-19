use crate::parser_pool::with_parser;
use octo_core::{
    AstNode, AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, ContainerKind, FileId,
    HoleKind, IncompleteCode, IncompleteSiteKey, JumpKind, LanguageId, LiteralKind, LoopKind,
    NormalizedAst, PatternHole,
};
use rustc_hash::FxHashMap;
use std::sync::Arc;
use tree_sitter::{Node, TreeCursor};

/// Output of single-pass file parsing and lowering.
///
/// Contains only `'static`, `Send + Sync` IR types; `tree_sitter::Tree` is dropped before return.
#[derive(Clone, Debug)]
pub struct LoweredFile {
    pub ast: NormalizedAst,
    pub incomplete: Vec<IncompleteSiteKey>,
}

/// Parses and lowers a Python source file in one `TreeCursor` pass into a `'static` [`NormalizedAst`].
pub(crate) fn parse_and_lower_python(file_id: FileId, text: Arc<str>) -> LoweredFile {
    let parse_res = with_parser(LanguageId::Python, |parser| {
        parser
            .parse(text.as_bytes(), None)
            .ok_or_else(|| "tree-sitter-python failed to produce a syntax tree".to_string())
    });

    match parse_res {
        Ok(tree) => lower_python_tree(file_id, text, tree.root_node(), None),
        Err(_err) => {
            let len = text.len().min(u32::MAX as usize) as u32;
            LoweredFile {
                ast: NormalizedAst::empty(file_id, LanguageId::Python, text),
                incomplete: vec![IncompleteSiteKey::new(
                    file_id,
                    ByteSpan::new(0, len),
                    IncompleteCode::SyntaxParseError,
                    None,
                )],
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
    lower_python_tree(FileId(0), rewritten_text, root, Some(&hole_map)).ast
}

struct Lowerer<'h> {
    file_id: FileId,
    nodes: Vec<AstNode>,
    children_buf: Vec<AstNodeId>,
    hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
    incomplete: Vec<IncompleteSiteKey>,
    saw_syntax_error: bool,
}

impl<'h> Lowerer<'h> {
    fn new(
        file_id: FileId,
        hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
        node_cap: usize,
    ) -> Self {
        Self {
            file_id,
            nodes: Vec::with_capacity(node_cap),
            children_buf: Vec::with_capacity(node_cap),
            hole_map,
            incomplete: Vec::new(),
            saw_syntax_error: false,
        }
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
        out: &mut Vec<AstNodeId>,
    ) {
        let node = cursor.node();
        let span = node_span(node);

        if node.is_missing() {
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
            self.record_syntax_error(span);
            let id = self.push_node(
                AstNodeKind::Opaque(IncompleteCode::SyntaxParseError),
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            let mut kids = Vec::new();
            self.lower_children(cursor, id, &mut kids);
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
            self.lower_children(cursor, parent, out);
            return;
        }

        // Expression statements: unwrap assigns, augmented assigns, yields, and pattern statement ellipses directly.
        if kind_str == "expression_statement" {
            let mut inner = Vec::new();
            self.lower_children(cursor, parent, &mut inner);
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
            let id = self.push_node(
                AstNodeKind::FormatString,
                span,
                Some(parent),
                AstNodeDetail::Literal(LiteralKind::String),
            );
            let mut kids = Vec::new();
            let mut has_interp = false;
            self.lower_string_children(cursor, id, &mut kids, &mut has_interp);
            if !has_interp
                && kids
                    .iter()
                    .all(|&k| self.nodes[k.0 as usize].kind == AstNodeKind::Literal)
            {
                // Roll back pure static content children so plain strings remain compact leaves.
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
                            let op_id = self.push_node(
                                AstNodeKind::Operator,
                                node_span(child),
                                Some(id),
                                AstNodeDetail::None,
                            );
                            kids.push(op_id);
                        }
                    } else {
                        self.lower_current(cursor, id, &mut kids);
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
                        self.lower_current(cursor, id, &mut kids);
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
                // Unmodeled construct: emit PrecisionTierGap and preserve children so nested patterns remain visible.
                self.record_unsupported(span);
                let id = self.push_node(
                    AstNodeKind::Opaque(IncompleteCode::UnsupportedLanguageConstruct),
                    span,
                    Some(parent),
                    AstNodeDetail::None,
                );
                let mut kids = Vec::new();
                self.lower_children(cursor, id, &mut kids);
                self.set_children(id, &kids);
                out.push(id);
                return;
            }
        };

        // Leaf nodes do not need child recursion.
        if matches!(ast_kind, AstNodeKind::Identifier | AstNodeKind::Literal) {
            let id = self.push_node(ast_kind, span, Some(parent), detail);
            out.push(id);
            return;
        }

        let id = self.push_node(ast_kind, span, Some(parent), detail);
        let mut kids = Vec::new();
        self.lower_children(cursor, id, &mut kids);
        self.set_children(id, &kids);
        out.push(id);
    }

    fn lower_string_children(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        out: &mut Vec<AstNodeId>,
        has_interp: &mut bool,
    ) {
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                let ck = child.kind();
                if ck == "interpolation" {
                    *has_interp = true;
                    self.lower_current(cursor, parent, out);
                } else if ck == "string_content" || ck == "escape_sequence" {
                    let seg_id = self.push_node(
                        AstNodeKind::Literal,
                        node_span(child),
                        Some(parent),
                        AstNodeDetail::Literal(LiteralKind::String),
                    );
                    out.push(seg_id);
                } else if ck == "string" {
                    self.lower_string_children(cursor, parent, out, has_interp);
                } else if child.is_error() || child.is_missing() {
                    self.lower_current(cursor, parent, out);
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
        out: &mut Vec<AstNodeId>,
    ) {
        if cursor.goto_first_child() {
            loop {
                self.lower_current(cursor, parent, out);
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
) -> LoweredFile {
    let est_nodes = root.descendant_count().min(65_536);
    let mut lowerer = Lowerer::new(file_id, hole_map, est_nodes);
    let root_span = node_span(root);
    let root_id = lowerer.push_node(AstNodeKind::Module, root_span, None, AstNodeDetail::None);

    let mut cursor = root.walk();
    let mut kids = Vec::new();
    lowerer.lower_children(&mut cursor, root_id, &mut kids);
    lowerer.set_children(root_id, &kids);

    if root.has_error() && !lowerer.saw_syntax_error {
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
        | "generator_expression"
        | "for_in_clause"
        | "if_clause" => (AstNodeKind::Comprehension, AstNodeDetail::None),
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
        "list_splat" | "dictionary_splat" | "as_pattern" | "as_pattern_target" | "type"
        | "chevron" | "exec_statement" | "print_statement" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Other),
        ),
        _ => return None,
    })
}
