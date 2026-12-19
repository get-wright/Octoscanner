use crate::parser_pool::with_parser;
use octo_core::{
    AstNode, AstNodeId, AstNodeKind, ByteSpan, FileId, HoleKind, IncompleteCode, IncompleteSiteKey,
    LanguageId, NormalizedAst, PatternHole,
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

/// Detail constants for `AstNodeKind::Loop`.
pub const LOOP_FOR: u16 = 0;
pub const LOOP_WHILE: u16 = 1;

/// Detail constants for `AstNodeKind::Literal`.
pub const LIT_STRING: u16 = 1;
pub const LIT_NUMBER: u16 = 2;
pub const LIT_BOOL: u16 = 3;
pub const LIT_NONE: u16 = 4;
pub const LIT_ELLIPSIS: u16 = 5;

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
        detail: u16,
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
                0,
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
                0,
            );
            let mut kids = Vec::new();
            self.lower_children(cursor, id, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        let kind_str = node.kind();

        // Skip comments and unnamed punctuation tokens.
        if kind_str == "comment" {
            return;
        }
        if !node.is_named() {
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
                0,
            );
            out.push(id);
            return;
        }

        // Transparent wrapper nodes that do not add structural meaning.
        if kind_str == "parenthesized_expression" || kind_str == "argument_list" {
            self.lower_children(cursor, parent, out);
            return;
        }

        // Expression statements: unwrap assigns, augmented assigns, and pattern statement ellipses directly.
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
            let id = self.push_node(AstNodeKind::ExprStmt, span, Some(parent), 0);
            for &kid in &inner {
                self.nodes[kid.0 as usize].parent = Some(id);
            }
            self.set_children(id, &inner);
            out.push(id);
            return;
        }

        // Plain Python strings vs f-strings (single pass: only keep interpolation children).
        if kind_str == "string" || kind_str == "concatenated_string" {
            let id = self.push_node(AstNodeKind::FormatString, span, Some(parent), LIT_STRING);
            let mut kids = Vec::new();
            if cursor.goto_first_child() {
                loop {
                    let ck = cursor.node().kind();
                    if ck == "interpolation" || ck == "string" {
                        self.lower_string_child(cursor, id, &mut kids);
                    } else if cursor.node().is_error() || cursor.node().is_missing() {
                        self.lower_current(cursor, id, &mut kids);
                    }
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
                cursor.goto_parent();
            }
            if kids.is_empty() {
                self.nodes[id.0 as usize].kind = AstNodeKind::Literal;
            } else {
                self.set_children(id, &kids);
            }
            out.push(id);
            return;
        }

        // Operators: capture unnamed operator token span for structural equality.
        if matches!(
            kind_str,
            "binary_operator"
                | "boolean_operator"
                | "unary_operator"
                | "not_operator"
                | "comparison_operator"
                | "augmented_assignment"
        ) {
            let ast_kind = match kind_str {
                "binary_operator" => AstNodeKind::BinaryOp,
                "boolean_operator" => AstNodeKind::BoolOp,
                "unary_operator" | "not_operator" => AstNodeKind::UnaryOp,
                "comparison_operator" => AstNodeKind::Compare,
                "augmented_assignment" => AstNodeKind::AugAssign,
                _ => unreachable!(),
            };
            let id = self.push_node(ast_kind, span, Some(parent), 0);
            let mut kids = Vec::new();
            let mut first_op: Option<ByteSpan> = None;
            if cursor.goto_first_child() {
                loop {
                    let child = cursor.node();
                    if !child.is_named() {
                        let ck = child.kind();
                        if ck != "comment" && first_op.is_none() {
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
                    0,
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

    fn lower_string_child(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        out: &mut Vec<AstNodeId>,
    ) {
        let child = cursor.node();
        if child.kind() == "interpolation" {
            self.lower_current(cursor, parent, out);
        } else if child.kind() == "string" && cursor.goto_first_child() {
            loop {
                let gck = cursor.node().kind();
                if gck == "interpolation" || cursor.node().is_error() || cursor.node().is_missing()
                {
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
    let root_id = lowerer.push_node(AstNodeKind::Module, root_span, None, 0);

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

fn classify_python_kind(kind: &str) -> Option<(AstNodeKind, u16)> {
    Some(match kind {
        "module" => (AstNodeKind::Module, 0),
        "block" => (AstNodeKind::Block, 0),
        "function_definition" => (AstNodeKind::FunctionDef, 0),
        "parameters" => (AstNodeKind::Parameters, 0),
        "default_parameter"
        | "typed_parameter"
        | "typed_default_parameter"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "keyword_separator"
        | "positional_separator" => (AstNodeKind::Parameter, 0),
        "class_definition" => (AstNodeKind::ClassDef, 0),
        "decorated_definition" => (AstNodeKind::Decorated, 0),
        "decorator" => (AstNodeKind::ExprStmt, 1),
        "call" => (AstNodeKind::Call, 0),
        "keyword_argument" => (AstNodeKind::KeywordArg, 0),
        "attribute" => (AstNodeKind::Attribute, 0),
        "subscript" => (AstNodeKind::Subscript, 0),
        "slice" => (AstNodeKind::Slice, 0),
        "assignment" => (AstNodeKind::Assign, 0),
        "return_statement" => (AstNodeKind::Return, 0),
        "raise_statement" => (AstNodeKind::Raise, 0),
        "assert_statement" => (AstNodeKind::Assert, 0),
        "delete_statement" => (AstNodeKind::Delete, 0),
        "pass_statement" | "break_statement" | "continue_statement" | "global_statement"
        | "nonlocal_statement" => (AstNodeKind::ControlJump, 0),
        "if_statement" => (AstNodeKind::If, 0),
        "elif_clause" => (AstNodeKind::Else, 1),
        "else_clause" => (AstNodeKind::Else, 0),
        "for_statement" => (AstNodeKind::Loop, LOOP_FOR),
        "while_statement" => (AstNodeKind::Loop, LOOP_WHILE),
        "try_statement" => (AstNodeKind::Try, 0),
        "except_clause" | "except_group_clause" => (AstNodeKind::Except, 0),
        "finally_clause" => (AstNodeKind::Finally, 0),
        "with_statement" | "with_clause" | "with_item" => (AstNodeKind::With, 0),
        "import_statement"
        | "import_from_statement"
        | "future_import_statement"
        | "aliased_import"
        | "dotted_name"
        | "relative_import"
        | "wildcard_import"
        | "import_prefix" => (AstNodeKind::Import, 0),
        "conditional_expression" => (AstNodeKind::Conditional, 0),
        "named_expression" => (AstNodeKind::NamedExpr, 0),
        "await" => (AstNodeKind::Await, 0),
        "yield" => (AstNodeKind::Yield, 0),
        "lambda" | "lambda_parameters" => (AstNodeKind::Lambda, 0),
        "list_comprehension"
        | "dictionary_comprehension"
        | "set_comprehension"
        | "generator_expression"
        | "for_in_clause"
        | "if_clause" => (AstNodeKind::Comprehension, 0),
        "interpolation" | "format_specifier" | "type_conversion" => {
            (AstNodeKind::FormatInterpolation, 0)
        }
        "identifier" => (AstNodeKind::Identifier, 0),
        "integer" | "float" => (AstNodeKind::Literal, LIT_NUMBER),
        "true" | "false" => (AstNodeKind::Literal, LIT_BOOL),
        "none" => (AstNodeKind::Literal, LIT_NONE),
        "ellipsis" => (AstNodeKind::Literal, LIT_ELLIPSIS),
        "list" | "tuple" | "dictionary" | "set" | "pair" | "expression_list" | "pattern_list"
        | "tuple_pattern" | "list_pattern" | "dict_pattern" | "list_splat" | "dictionary_splat"
        | "as_pattern" | "as_pattern_target" | "type" | "chevron" | "exec_statement"
        | "print_statement" => (AstNodeKind::Container, 0),
        _ => return None,
    })
}
