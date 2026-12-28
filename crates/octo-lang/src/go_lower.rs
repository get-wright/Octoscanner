//! Single-pass `TreeCursor` lowering from `tree-sitter-go` 0.25.0 CST into
//! `'static` [`NormalizedAst`].
//!
//! All `tree-sitter` types and grammar node kinds stay strictly private here (ADR 0004).

use crate::name_kinds::Names;
use crate::names::Meanings;
use crate::parser_pool::with_parser;
use crate::{IncludeFacts, LoweredFile, ParseLimits};
use octo_core::{
    AstNode, AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, ContainerKind, FileId,
    HoleKind, ImportedNames, IncompleteCode, IncompleteSiteKey, JumpKind, LanguageId, LiteralKind,
    LoopKind, NormalizedAst, PatternHole, TypeForm,
};
use rustc_hash::FxHashMap;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tree_sitter::{Node, ParseOptions, ParseState, Point, TreeCursor};

/// Parses and lowers a Go source file in one `TreeCursor` pass into a `'static` [`NormalizedAst`].
pub(crate) fn parse_and_lower_go(
    file_id: FileId,
    text: Arc<str>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let mut cancelled = false;
    let mut timed_out = false;
    let bytes = text.as_bytes();
    let deadline = limits.deadline;
    let cancel = limits.cancel;

    let parse_res = with_parser(LanguageId::Go, |parser| {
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
            .ok_or_else(|| "tree-sitter-go failed to produce a syntax tree".to_string())
    });

    match parse_res {
        Ok(tree) => lower_go_tree(file_id, text, tree.root_node(), None, limits),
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
                ast: NormalizedAst::empty(file_id, LanguageId::Go, text),
                incomplete,
                included_headers: Vec::new(),
                include_facts: IncludeFacts::default(),
                imports: None,
                meanings: Meanings::default(),
                cancelled,
                timed_out,
            }
        }
    }
}

/// Lowers an already-parsed Go pattern CST subtree (either a whole `source_file` or
/// the extracted synthetic `func _() { ... }` body) using rewritten placeholder spans.
pub(crate) fn lower_go_pattern_subtree(
    rewritten_text: Arc<str>,
    container: Node<'_>,
    holes: &[PatternHole],
) -> NormalizedAst {
    let mut hole_map: FxHashMap<ByteSpan, (u32, HoleKind)> =
        FxHashMap::with_capacity_and_hasher(holes.len(), Default::default());
    for hole in holes {
        hole_map.insert(hole.rewritten_span, (hole.id, hole.kind.as_hole_kind()));
    }
    let limits = ParseLimits::default();
    lower_go_tree(
        FileId(0),
        rewritten_text,
        container,
        Some(&hole_map),
        &limits,
    )
    .ast
}

struct Lowerer<'h, 'l> {
    file_id: FileId,
    source: &'l str,
    nodes: Vec<AstNode>,
    children_buf: Vec<AstNodeId>,
    hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
    limits: &'l ParseLimits<'l>,
    incomplete: Vec<IncompleteSiteKey>,
    names: Names,
    saw_syntax_error: bool,
    node_budget_exceeded: bool,
    cancelled: bool,
    timed_out: bool,
    steps: u32,
}

impl<'h, 'l> Lowerer<'h, 'l> {
    fn new(
        file_id: FileId,
        source: &'l str,
        hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
        limits: &'l ParseLimits<'l>,
        node_cap: usize,
    ) -> Self {
        Self {
            file_id,
            source,
            nodes: Vec::with_capacity(node_cap),
            children_buf: Vec::with_capacity(node_cap),
            hole_map,
            limits,
            incomplete: Vec::new(),
            names: Names::default(),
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
        node.no_value = self.names.of(span);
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
    fn slice(&self, span: ByteSpan) -> &str {
        self.source
            .get(span.start as usize..span.end as usize)
            .unwrap_or("")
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

    /// Lowers the node at `cursor`, and takes back what it says of the names in it.
    fn lower_current(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        depth: u32,
        out: &mut Vec<AstNodeId>,
    ) {
        let outer = self.names.scope;
        self.lower_node(cursor, parent, depth, out);
        self.names.scope = outer;
    }

    fn lower_node(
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

        // Skip comments, empty statements, and unnamed punctuation tokens.
        if kind_str == "comment" || kind_str == "empty_statement" || !node.is_named() {
            return;
        }
        self.names.note_go(node, kind_str, self.source);

        // Check pattern hole substitution before standard identifier lowering.
        if matches!(
            kind_str,
            "identifier"
                | "field_identifier"
                | "package_identifier"
                | "type_identifier"
                | "label_name"
        ) && let Some(hm) = self.hole_map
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

        // Transparent wrappers that do not add structural meaning. `(T)` is the type `T`.
        if matches!(
            kind_str,
            "parenthesized_expression"
                | "parenthesized_type"
                | "argument_list"
                | "var_spec_list"
                | "statement_list"
                | "type_elem"
        ) {
            self.lower_children(cursor, parent, depth + 1, out);
            return;
        }

        // Lift rule `...` holes out of `parameter_declaration` so `octo-match` sees sequence
        // holes directly under `Parameters`. Go lets names share a type, so `..., $X int`
        // parses the `...` as one of the names.
        if kind_str == "parameter_declaration" && self.hole_map.is_some() {
            let mut inner = Vec::new();
            self.lower_children(cursor, parent, depth + 1, &mut inner);
            let holes = inner
                .iter()
                .take_while(|id| {
                    matches!(
                        self.nodes[id.0 as usize].kind,
                        AstNodeKind::Hole {
                            kind: HoleKind::ParameterEllipsis,
                            ..
                        }
                    )
                })
                .count();
            out.extend(inner.drain(..holes));
            if inner.is_empty() {
                return;
            }
            if !self.has_node_budget(span) {
                out.extend(inner);
                return;
            }
            let span = if holes == 0 {
                span
            } else {
                ByteSpan::new(self.nodes[inner[0].0 as usize].span.start, span.end)
            };
            let id = self.push_node(
                AstNodeKind::Parameter,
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

        // Expression statements, and `<-ch` as a case of a `select`: unwrap assigns, aug-assigns, and
        // statement/expression ellipses.
        if kind_str == "expression_statement"
            || (kind_str == "receive_statement" && node.child_by_field_name("left").is_none())
        {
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

        // `var_spec` / `const_spec`: lower initialized specs directly to `Assign` so local taint
        // and assignment patterns observe `var x = src()` identically to `x := src()`.
        if kind_str == "var_spec" || kind_str == "const_spec" {
            self.lower_var_or_const_spec(cursor, parent, depth, span, out);
            return;
        }

        // `for_clause`: preserve exact `[init, cond, update]` slots using `JumpKind::Pass`
        // placeholders for omitted clauses so `for ; cond; {}` and `for ; ; upd {}` stay exact.
        if kind_str == "for_clause" {
            self.lower_for_clause(cursor, parent, depth, span, out);
            return;
        }

        // `call_expression`: generic calls with `type_arguments` (`G[T, U](x)`), generic 2+-arg
        // calls parsed by `tree-sitter-go` as `call_expression(function: index_expression)`, and
        // single-arg calls on an identifier/selector (`T(x)` / `pkg.T(x)`) become `AmbiguousCallOrCast`.
        if kind_str == "call_expression" {
            if !self.has_node_budget(span) {
                return;
            }
            let func_node = node.child_by_field_name("function");
            let has_type_args = node.child_by_field_name("type_arguments").is_some();
            let func_is_index = func_node.is_some_and(|f| f.kind() == "index_expression");
            let is_single_arg_named = func_node
                .is_some_and(|f| matches!(f.kind(), "identifier" | "selector_expression"))
                && node
                    .child_by_field_name("arguments")
                    .is_some_and(|a| a.named_child_count() == 1);
            let ast_kind = if has_type_args || func_is_index || is_single_arg_named {
                AstNodeKind::AmbiguousCallOrCast
            } else {
                AstNodeKind::Call
            };
            let id = self.push_node(ast_kind, span, Some(parent), AstNodeDetail::None);
            let mut kids = Vec::new();
            if func_is_index && !has_type_args && cursor.goto_first_child() {
                // Flatten `index_expression(G, T)` into `[G, Container(Other)[T], ...args]`
                // so `G[string]("a", "b")` matches `G[string](...)` and `G[string](x)` identically.
                loop {
                    if self.aborted() {
                        break;
                    }
                    let field = cursor.field_name();
                    if field == Some("function") && cursor.node().kind() == "index_expression" {
                        let idx_span = node_span(cursor.node());
                        if cursor.goto_first_child() {
                            let mut idx_kids = Vec::new();
                            loop {
                                if self.aborted() {
                                    break;
                                }
                                let sub_field = cursor.field_name();
                                if sub_field == Some("operand") {
                                    self.lower_current(cursor, id, depth + 2, &mut kids);
                                } else if sub_field == Some("index") {
                                    self.lower_current(cursor, id, depth + 2, &mut idx_kids);
                                }
                                if !cursor.goto_next_sibling() {
                                    break;
                                }
                            }
                            cursor.goto_parent();
                            if !idx_kids.is_empty() && self.has_node_budget(idx_span) {
                                let targs_span = ByteSpan::new(
                                    self.nodes[idx_kids[0].0 as usize].span.start,
                                    self.nodes[idx_kids.last().unwrap().0 as usize].span.end,
                                );
                                let targs_id = self.push_node(
                                    AstNodeKind::Container,
                                    targs_span,
                                    Some(id),
                                    AstNodeDetail::Container(ContainerKind::Other),
                                );
                                for &ik in &idx_kids {
                                    self.nodes[ik.0 as usize].parent = Some(targs_id);
                                }
                                self.set_children(targs_id, &idx_kids);
                                kids.push(targs_id);
                            }
                        }
                    } else {
                        self.lower_current(cursor, id, depth + 1, &mut kids);
                    }
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
                cursor.goto_parent();
            } else {
                self.lower_children(cursor, id, depth + 1, &mut kids);
            }
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // `type_conversion_expression` whose `type` is a `generic_type` (e.g., `G[string](x)`
        // or pattern `G[string](...)`): `tree-sitter-go` parses 1-arg generic calls this way
        // while 2+-arg generic calls parse as `call_expression(function, type_arguments, args)`.
        // Flatten `[G, [T], x]` so both share the exact same `AmbiguousCallOrCast` shape!
        if kind_str == "type_conversion_expression"
            && node
                .child_by_field_name("type")
                .is_some_and(|t| t.kind() == "generic_type")
        {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::AmbiguousCallOrCast,
                span,
                Some(parent),
                AstNodeDetail::None,
            );
            let mut kids = Vec::new();
            if cursor.goto_first_child() {
                loop {
                    if self.aborted() {
                        break;
                    }
                    let field = cursor.field_name();
                    if field == Some("type") && cursor.node().kind() == "generic_type" {
                        // `a[i.x](y)` is read as a conversion to a type with type arguments.
                        let outer = self.names.scope;
                        self.names.scope.types_are_values = true;
                        self.lower_children(cursor, id, depth + 1, &mut kids);
                        self.names.scope = outer;
                    } else {
                        self.lower_current(cursor, id, depth + 1, &mut kids);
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

        // `type_switch_statement`: when `alias` is present (`switch x := v.(type)`), emit an
        // `Assign` (`x := v`) in the switch header so both matching and local taint bind `x`.
        if kind_str == "type_switch_statement" && node.child_by_field_name("alias").is_some() {
            self.lower_type_switch_with_alias(cursor, parent, depth, span, out);
            return;
        }

        // `range_clause`: capture exact `:=` or `=` operator token span (never substring search).
        if kind_str == "range_clause" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::Container,
                span,
                Some(parent),
                AstNodeDetail::Clause(ClauseKind::Range),
            );
            let mut op_span = ByteSpan::new(span.start, span.start);
            let mut kids = Vec::new();
            if cursor.goto_first_child() {
                loop {
                    if self.aborted() {
                        break;
                    }
                    let c = cursor.node();
                    if !c.is_named() {
                        if matches!(c.kind(), ":=" | "=") {
                            op_span = node_span(c);
                        }
                    } else {
                        self.lower_current(cursor, id, depth + 1, &mut kids);
                    }
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
                cursor.goto_parent();
            }
            self.nodes[id.0 as usize].op_span = op_span;
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // `import_spec`: flag `import "C"` (cgo) as an explicit PrecisionTierGap (ADR 0002).
        if kind_str == "import_spec" {
            if let Some(path_node) = node.child_by_field_name("path") {
                let path_text = self.slice(node_span(path_node));
                if path_text == "\"C\"" || path_text == "`C`" {
                    self.record_unsupported(span);
                }
            }
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(AstNodeKind::Import, span, Some(parent), AstNodeDetail::None);
            let mut kids = Vec::new();
            self.lower_children(cursor, id, depth + 1, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // Operator-bearing expressions & statements: preserve exact operator token span.
        if matches!(
            kind_str,
            "binary_expression"
                | "unary_expression"
                | "short_var_declaration"
                | "assignment_statement"
                | "inc_statement"
                | "dec_statement"
                | "receive_statement"
        ) {
            self.lower_op_node(cursor, kind_str, parent, depth, span, out);
            return;
        }

        // Go concurrency / unmodeled constructs: emit `Opaque` + `PrecisionTierGap` while
        // preserving children so nested sinks/sources remain visible (ADR 0002).
        if matches!(kind_str, "go_statement" | "send_statement") {
            if !self.has_node_budget(span) {
                return;
            }
            self.record_unsupported(span);
            let detail = if kind_str == "go_statement" {
                AstNodeDetail::Spawn
            } else {
                AstNodeDetail::Send
            };
            let id = self.push_node(
                AstNodeKind::Opaque(IncompleteCode::UnsupportedLanguageConstruct),
                span,
                Some(parent),
                detail,
            );
            let mut kids = Vec::new();
            self.lower_children(cursor, id, depth + 1, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // Leaf string/rune/number/bool/nil/iota/identifier nodes (no child recursion).
        if let Some((ast_kind, detail)) = classify_go_kind(node, kind_str) {
            if !self.has_node_budget(span) {
                return;
            }
            if matches!(ast_kind, AstNodeKind::Identifier | AstNodeKind::Literal) {
                let id = self.push_node(ast_kind, span, Some(parent), detail);
                self.nodes[id.0 as usize].no_value = self.names.of_leaf(span, kind_str);
                out.push(id);
                return;
            }
            let id = self.push_node(ast_kind, span, Some(parent), detail);
            let mut kids = Vec::new();
            self.lower_children(cursor, id, depth + 1, &mut kids);
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // Unknown / unmodeled CST node: emit `Opaque` + `PrecisionTierGap` preserving children.
        if !self.has_node_budget(span) {
            return;
        }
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
    }

    fn lower_op_node(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        kind_str: &str,
        parent: AstNodeId,
        depth: u32,
        span: ByteSpan,
        out: &mut Vec<AstNodeId>,
    ) {
        if !self.has_node_budget(span) {
            return;
        }

        // Extract operator span first (zero allocation) so we can classify `&&`/`||`, `=` vs `+=`, and `<-`.
        let op_span = cursor
            .node()
            .child_by_field_name("operator")
            .map(node_span)
            .or_else(|| {
                let mut found = None;
                if cursor.goto_first_child() {
                    loop {
                        let c = cursor.node();
                        if !c.is_named() && c.kind() != "comment" {
                            found = Some(node_span(c));
                            break;
                        }
                        if !cursor.goto_next_sibling() {
                            break;
                        }
                    }
                    cursor.goto_parent();
                }
                found
            })
            .unwrap_or_else(|| ByteSpan::new(span.start, span.start));
        let op_text = self.slice(op_span);

        // Channel receive unary op (`<-ch`) is outside the Go precision tier.
        if kind_str == "unary_expression" && op_text == "<-" {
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

        let ast_kind = match kind_str {
            "binary_expression" => {
                if matches!(op_text, "&&" | "||") {
                    AstNodeKind::BoolOp
                } else {
                    AstNodeKind::BinaryOp
                }
            }
            "unary_expression" => AstNodeKind::UnaryOp,
            // `case v := <-ch`
            "short_var_declaration" | "receive_statement" => AstNodeKind::Assign,
            "assignment_statement" => {
                if op_text == "=" {
                    AstNodeKind::Assign
                } else {
                    AstNodeKind::AugAssign
                }
            }
            "inc_statement" | "dec_statement" => AstNodeKind::AugAssign,
            _ => unreachable!(),
        };

        let id = self.push_node(ast_kind, span, Some(parent), AstNodeDetail::None);
        self.nodes[id.0 as usize].op_span = op_span;
        let mut kids = Vec::new();
        self.lower_children(cursor, id, depth + 1, &mut kids);
        // The same shape as `v := <-ch` outside a `select`, for the same patterns to match.
        if kind_str == "receive_statement"
            && let Some(value) = kids.pop()
        {
            kids.push(self.wrap_in_list(id, &[value]).unwrap_or(value));
        }
        self.set_children(id, &kids);
        out.push(id);
    }

    /// Puts `items` into a list below `parent`.
    fn wrap_in_list(&mut self, parent: AstNodeId, items: &[AstNodeId]) -> Option<AstNodeId> {
        let (first, last) = (items.first()?, items.last()?);
        let span = ByteSpan::new(
            self.nodes[first.0 as usize].span.start,
            self.nodes[last.0 as usize].span.end,
        );
        if !self.has_node_budget(span) {
            return None;
        }
        let detail = AstNodeDetail::Container(ContainerKind::Tuple);
        let list = self.push_node(AstNodeKind::Container, span, Some(parent), detail);
        for item in items {
            self.nodes[item.0 as usize].parent = Some(list);
        }
        self.set_children(list, items);
        Some(list)
    }

    fn lower_var_or_const_spec(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        depth: u32,
        span: ByteSpan,
        out: &mut Vec<AstNodeId>,
    ) {
        if !self.has_node_budget(span) {
            return;
        }
        let has_value = cursor.node().child_by_field_name("value").is_some();
        if !has_value {
            let id = self.push_node(
                AstNodeKind::Declaration,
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

        let assign_id = self.push_node(
            AstNodeKind::Assign,
            span,
            Some(parent),
            AstNodeDetail::VarDecl,
        );
        let mut name_ids = Vec::new();
        let mut type_ids = Vec::new();
        let mut value_ids = Vec::new();
        let mut eq_span = ByteSpan::new(span.start, span.start);

        if cursor.goto_first_child() {
            loop {
                if self.aborted() {
                    break;
                }
                let field = cursor.field_name();
                let child = cursor.node();
                if !child.is_named() {
                    if child.kind() == "=" {
                        eq_span = node_span(child);
                    }
                } else if field == Some("name") {
                    self.lower_current(cursor, assign_id, depth + 1, &mut name_ids);
                } else if field == Some("type") {
                    self.lower_current(cursor, assign_id, depth + 1, &mut type_ids);
                } else if field == Some("value") {
                    self.lower_current(cursor, assign_id, depth + 1, &mut value_ids);
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }

        self.nodes[assign_id.0 as usize].op_span = eq_span;
        let mut kids = Vec::with_capacity(3);
        if name_ids.len() == 1 {
            kids.push(name_ids[0]);
        } else if name_ids.len() > 1 {
            match self.wrap_in_list(assign_id, &name_ids) {
                Some(list) => kids.push(list),
                None => kids.extend(name_ids),
            }
        }
        // What reads an assignment takes its last child for the value.
        if !value_ids.is_empty() {
            kids.extend(type_ids);
        }
        kids.extend(value_ids);
        self.set_children(assign_id, &kids);
        out.push(assign_id);
    }

    fn lower_type_switch_with_alias(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        depth: u32,
        span: ByteSpan,
        out: &mut Vec<AstNodeId>,
    ) {
        if !self.has_node_budget(span) {
            return;
        }
        let sw_id = self.push_node(AstNodeKind::Switch, span, Some(parent), AstNodeDetail::None);
        let mut kids = Vec::new();
        let mut alias_id: Option<AstNodeId> = None;
        let mut value_id: Option<AstNodeId> = None;
        let mut op_span = ByteSpan::new(span.start, span.start);

        if cursor.goto_first_child() {
            loop {
                if self.aborted() {
                    break;
                }
                let field = cursor.field_name();
                let child = cursor.node();
                if !child.is_named() {
                    if matches!(child.kind(), ":=" | "=") {
                        op_span = node_span(child);
                    }
                } else if field == Some("alias") {
                    let mut tmp = Vec::new();
                    self.lower_current(cursor, sw_id, depth + 1, &mut tmp);
                    alias_id = tmp.first().copied();
                } else if field == Some("value") {
                    let mut tmp = Vec::new();
                    self.lower_current(cursor, sw_id, depth + 1, &mut tmp);
                    value_id = tmp.first().copied();
                } else {
                    self.lower_current(cursor, sw_id, depth + 1, &mut kids);
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }

        if let (Some(alias), Some(value)) = (alias_id, value_id) {
            let assign_span = ByteSpan::new(
                self.nodes[alias.0 as usize].span.start,
                self.nodes[value.0 as usize].span.end,
            );
            if self.has_node_budget(assign_span) {
                let assign_id = self.push_node(
                    AstNodeKind::Assign,
                    assign_span,
                    Some(sw_id),
                    AstNodeDetail::None,
                );
                self.nodes[assign_id.0 as usize].op_span = op_span;
                self.nodes[alias.0 as usize].parent = Some(assign_id);
                self.nodes[value.0 as usize].parent = Some(assign_id);
                self.set_children(assign_id, &[alias, value]);
                // Insert right before the cases (after any initializer).
                let insert_pos = kids
                    .iter()
                    .position(|&k| self.nodes[k.0 as usize].kind == AstNodeKind::Case)
                    .unwrap_or(kids.len());
                kids.insert(insert_pos, assign_id);
            }
        } else {
            if let Some(a) = alias_id {
                kids.push(a);
            }
            if let Some(v) = value_id {
                kids.push(v);
            }
        }

        self.set_children(sw_id, &kids);
        out.push(sw_id);
    }

    fn lower_for_clause(
        &mut self,
        cursor: &mut TreeCursor<'_>,
        parent: AstNodeId,
        depth: u32,
        span: ByteSpan,
        out: &mut Vec<AstNodeId>,
    ) {
        if !self.has_node_budget(span) {
            return;
        }
        let id = self.push_node(
            AstNodeKind::Container,
            span,
            Some(parent),
            AstNodeDetail::Container(ContainerKind::Other),
        );
        let mut init_id: Option<AstNodeId> = None;
        let mut cond_id: Option<AstNodeId> = None;
        let mut upd_id: Option<AstNodeId> = None;

        if cursor.goto_first_child() {
            loop {
                if self.aborted() {
                    break;
                }
                let field = cursor.field_name();
                let mut slot = Vec::new();
                self.lower_current(cursor, id, depth + 1, &mut slot);
                if let Some(&first) = slot.first() {
                    match field {
                        Some("initializer") => init_id = Some(first),
                        Some("condition") => cond_id = Some(first),
                        Some("update") => upd_id = Some(first),
                        _ => {}
                    }
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }

        let empty_span = ByteSpan::new(span.start, span.start);
        let mut kids = Vec::with_capacity(3);
        for slot in [init_id, cond_id, upd_id] {
            if let Some(kid) = slot {
                kids.push(kid);
            } else if self.has_node_budget(empty_span) {
                let pass = self.push_node(
                    AstNodeKind::ControlJump,
                    empty_span,
                    Some(id),
                    AstNodeDetail::Jump(JumpKind::Pass),
                );
                kids.push(pass);
            }
        }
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

fn lower_go_tree(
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
    let source = text.as_ref();
    let mut lowerer = Lowerer::new(file_id, source, hole_map, limits, est_nodes);
    let root_span = node_span(root);
    let root_id = lowerer.push_node(AstNodeKind::Module, root_span, None, AstNodeDetail::None);

    let mut cursor = root.walk();
    let mut kids = Vec::new();
    lowerer.lower_children(&mut cursor, root_id, 1, &mut kids);
    lowerer.set_children(root_id, &kids);

    if root.has_error() && !lowerer.saw_syntax_error && !lowerer.cancelled && !lowerer.timed_out {
        lowerer.record_syntax_error(root_span);
    }

    let Lowerer {
        nodes,
        children_buf,
        incomplete,
        cancelled,
        timed_out,
        ..
    } = lowerer;

    LoweredFile {
        ast: NormalizedAst {
            file: file_id,
            language: LanguageId::Go,
            text,
            nodes,
            children: children_buf,
            root: root_id,
            span_map: None,
            names: ImportedNames::default(),
        },
        incomplete,
        included_headers: Vec::new(),
        include_facts: IncludeFacts::default(),
        imports: None,
        meanings: Meanings::default(),
        cancelled,
        timed_out,
    }
}

#[inline]
fn node_span(node: Node<'_>) -> ByteSpan {
    ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

/// Whether a node is a `Container` of the kind `Other` or one of a punctuated type. A reader that
/// looks for a type written in place has to take both: `[]T` is punctuated, `p.T` is `Other`.
pub(crate) fn is_other_or_punctuated_type(detail: AstNodeDetail) -> bool {
    matches!(
        detail,
        AstNodeDetail::Container(ContainerKind::Other | ContainerKind::PunctuatedType(_))
    )
}

fn type_form(node: Node<'_>, kind: &str) -> Option<TypeForm> {
    Some(match kind {
        "pointer_type" => TypeForm::Pointer,
        // Semgrep and OpenGrep read `[...]T` as `[]T`.
        "slice_type" | "implicit_length_array_type" => TypeForm::Slice,
        "array_type" => TypeForm::Array,
        "map_type" => TypeForm::Map,
        "function_type" => TypeForm::Function,
        "channel_type" => channel_form(node),
        _ => return None,
    })
}

/// Whether the `<-` of a `channel_type` is in front of `chan` or behind it, if it has one.
fn arrow_is_in_front(node: Node<'_>) -> Option<bool> {
    let mut cursor = node.walk();
    let at = node.children(&mut cursor).position(|c| c.kind() == "<-");
    at.map(|at| at == 0)
}

/// Go gives a `<-` to the leftmost `chan` that can take it: `chan<- chan int` is
/// `chan<- (chan int)`. The grammar reads it as `chan (<-chan int)`.
fn channel_form(node: Node<'_>) -> TypeForm {
    let is_channel = |n: &Node<'_>| n.kind() == "channel_type";
    match arrow_is_in_front(node) {
        Some(false) => return TypeForm::SendChannel,
        // It stays here unless a `chan` around this one is without an arrow of its own.
        Some(true) => {
            let mut around = std::iter::successors(node.parent(), Node::parent)
                .take_while(|n| is_channel(n) && arrow_is_in_front(*n) != Some(false));
            if !around.any(|n| arrow_is_in_front(n).is_none()) {
                return TypeForm::ReceiveChannel;
            }
        }
        None => {}
    }
    let element = node.child_by_field_name("value").filter(is_channel);
    if element.and_then(arrow_is_in_front) == Some(true) {
        TypeForm::SendChannel
    } else {
        TypeForm::Channel
    }
}

fn classify_go_kind(node: Node<'_>, kind: &str) -> Option<(AstNodeKind, AstNodeDetail)> {
    Some(match kind {
        "block" => (AstNodeKind::Block, AstNodeDetail::None),
        "package_clause" | "var_declaration" | "const_declaration" | "type_declaration" => {
            (AstNodeKind::Declaration, AstNodeDetail::None)
        }
        "import_declaration" | "import_spec_list" | "dot" => {
            (AstNodeKind::Import, AstNodeDetail::None)
        }
        "function_declaration" | "method_declaration" => {
            (AstNodeKind::FunctionDef, AstNodeDetail::None)
        }
        "parameter_list" => (AstNodeKind::Parameters, AstNodeDetail::None),
        "parameter_declaration" | "variadic_parameter_declaration" => {
            (AstNodeKind::Parameter, AstNodeDetail::None)
        }
        "func_literal" => (AstNodeKind::Lambda, AstNodeDetail::None),
        "selector_expression" => (AstNodeKind::Attribute, AstNodeDetail::None),
        "index_expression" => (AstNodeKind::Subscript, AstNodeDetail::None),
        "slice_expression" => (AstNodeKind::Slice, AstNodeDetail::None),
        "type_conversion_expression" | "type_instantiation_expression" => {
            (AstNodeKind::AmbiguousCallOrCast, AstNodeDetail::None)
        }
        "if_statement" => (AstNodeKind::If, AstNodeDetail::None),
        "expression_switch_statement" | "type_switch_statement" => {
            (AstNodeKind::Switch, AstNodeDetail::None)
        }
        "select_statement" => (AstNodeKind::Switch, AstNodeDetail::Select),
        "expression_case" | "type_case" | "communication_case" => {
            (AstNodeKind::Case, AstNodeDetail::Clause(ClauseKind::Case))
        }
        "default_case" => (
            AstNodeKind::Case,
            AstNodeDetail::Clause(ClauseKind::Default),
        ),
        "fallthrough_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Fallthrough),
        ),
        "break_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Break),
        ),
        "continue_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Continue),
        ),
        "goto_statement" => (
            AstNodeKind::ControlJump,
            AstNodeDetail::Jump(JumpKind::Goto),
        ),
        "for_statement" => (AstNodeKind::Loop, AstNodeDetail::Loop(LoopKind::For)),
        "range_clause" => (
            AstNodeKind::Container,
            AstNodeDetail::Clause(ClauseKind::Range),
        ),
        "defer_statement" => (AstNodeKind::Defer, AstNodeDetail::None),
        "labeled_statement" => (AstNodeKind::LabeledStmt, AstNodeDetail::None),
        "return_statement" => (AstNodeKind::Return, AstNodeDetail::None),
        "expression_list" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Tuple),
        ),
        "variadic_argument" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::ListSplat),
        ),
        "composite_literal" | "literal_value" | "literal_element" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::List),
        ),
        "keyed_element" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Pair),
        ),
        // Identifiers
        "identifier" | "blank_identifier" | "field_identifier" | "package_identifier"
        | "type_identifier" | "label_name" => (AstNodeKind::Identifier, AstNodeDetail::None),
        // Literals
        "interpreted_string_literal"
        | "interpreted_string_literal_content"
        | "raw_string_literal"
        | "raw_string_literal_content"
        | "rune_literal"
        | "escape_sequence" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::String),
        ),
        "int_literal" | "float_literal" | "imaginary_literal" | "iota" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::Number),
        ),
        "true" | "false" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::Bool),
        ),
        "nil" => (
            AstNodeKind::Literal,
            AstNodeDetail::Literal(LiteralKind::None),
        ),
        "type_assertion_expression" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::TypeAssertion),
        ),
        // The other Go type expressions & declarations (structural, non-gap).
        "struct_type"
        | "interface_type"
        | "generic_type"
        | "qualified_type"
        | "negated_type"
        | "type_arguments"
        | "type_parameter_list"
        | "type_parameter_declaration"
        | "type_constraint"
        | "field_declaration_list"
        | "field_declaration"
        | "method_elem"
        | "type_spec"
        | "type_alias" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Other),
        ),
        _ => {
            let detail =
                AstNodeDetail::Container(ContainerKind::PunctuatedType(type_form(node, kind)?));
            (AstNodeKind::Container, detail)
        }
    })
}
