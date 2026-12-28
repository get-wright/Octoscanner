//! Single-pass `tree-sitter-c` (0.24.2) and `tree-sitter-cpp` (0.23.4) CST lowering into `NormalizedAst` (ADR 0004).
//!
//! Handles both the original unpreprocessed view (for `mode: search` rules) and the
//! bounded preprocessed view reusing `c_preproc::preprocess_c` with `SpanMap`
//! provenance (for `mode: taint` specs and `FunctionCfg` lowering).
//!
//! Models C++ namespaces, classes/structs, inheritance, templates, `try`/`catch`/`throw`,
//! `new`/`delete`, range-for, `using` declarations, `AmbiguousDeclOrCtor` nodes
//! (`Widget w(src);`), and detects C++20 module syntax (`export module`, `module`,
//! `import`) as explicit `IncompleteCode::UnsupportedLanguageConstruct` Precision-tier gaps
//! (never crashing or misclassifying them as syntax errors).

use crate::IncludeFacts;
use crate::LoweredFile;
use crate::ParseLimits;
use crate::c_context::hide_class_macros;
use crate::c_preproc::{PreprocConfig, preprocess_c, scan_cpp_raw_string_end};
use crate::name_kinds::{Names, VALUE};
use crate::names::Meanings;
use crate::parser_pool::with_parser;
use octo_core::{
    AstNode, AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, ClauseKind, ContainerKind, FileId,
    HoleKind, ImportedNames, IncompleteCode, IncompleteSiteKey, JumpKind, LanguageId, LiteralKind,
    LoopKind, NormalizedAst, PatternHole, SpanMap,
};
use rustc_hash::FxHashMap;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tree_sitter::{Node, ParseOptions, ParseState, Point, TreeCursor};

/// Parses and lowers unpreprocessed C or C++ source into `NormalizedAst` (`OriginalView`).
pub(crate) fn parse_and_lower_original(
    language: LanguageId,
    file_id: FileId,
    text: Arc<str>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    parse_and_lower_buffer(language, file_id, text, None, limits)
}

/// Runs bounded C/C++ preprocessing and lowers the expanded buffer into a `NormalizedAst`
/// with binary-searchable `SpanMap` provenance (`AnalysisView`).
///
/// Any header that the file includes is expanded inside this buffer and parsed in the language of
/// the file. The `tree_sitter::Tree` is dropped immediately before returning.
pub(crate) fn preprocess_and_lower(
    language: LanguageId,
    file_id: FileId,
    file_path: Option<&Path>,
    text: &str,
    config: &PreprocConfig,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let mut pp_cfg = config.clone();
    let user_set_cplusplus = pp_cfg.defines.iter().any(|(k, _)| k == "__cplusplus")
        || pp_cfg.undefines.iter().any(|u| u == "__cplusplus");
    if !user_set_cplusplus {
        match language {
            LanguageId::Cpp => pp_cfg
                .defines
                .push(("__cplusplus".to_string(), Some("201703L".to_string()))),
            _ => pp_cfg.undefines.push("__cplusplus".to_string()),
        }
    }
    let pp = preprocess_c(file_id, file_path, text, &pp_cfg);
    let mut lowered =
        parse_and_lower_buffer(language, file_id, pp.expanded, Some(pp.span_map), limits);
    lowered.included_headers = pp.included_headers;
    lowered.include_facts = pp.include_facts;
    let mut combined = pp.incomplete;
    combined.extend(lowered.incomplete);
    lowered.incomplete = combined;
    lowered
}

fn parse_and_lower_buffer(
    language: LanguageId,
    file_id: FileId,
    text: Arc<str>,
    span_map: Option<Arc<SpanMap>>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let mut cancelled = false;
    let mut timed_out = false;
    let hidden = hide_class_macros(&text);
    let (bytes, hidden) = match &hidden {
        Some((bytes, spans)) => (&bytes[..], &spans[..]),
        None => (text.as_bytes(), &[][..]),
    };
    let deadline = limits.deadline;
    let cancel = limits.cancel;

    let parse_res = with_parser(language, |parser| {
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
            .ok_or_else(|| format!("no syntax tree for {language:?}"))
    });

    match parse_res {
        Ok(tree) => {
            let root = tree.root_node();
            let mut lowered = lower_tree(language, file_id, text, root, span_map, limits);
            // In the expanded text, these are macros that nothing defines.
            if let Some(span_map) = &lowered.ast.span_map {
                lowered.incomplete.extend(hidden.iter().map(|&span| {
                    let origin = span_map.resolve_span(span, file_id);
                    let code = IncompleteCode::UnsupportedLanguageConstruct;
                    IncompleteSiteKey::new(origin.file, origin.range, code, None)
                }));
            }
            lowered
        }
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
            let mut ast = NormalizedAst::empty(file_id, language, text);
            ast.span_map = span_map;
            LoweredFile {
                ast,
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

/// Lowers an already-parsed C or C++ pattern CST into `NormalizedAst`.
pub(crate) fn lower_pattern_tree(
    language: LanguageId,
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
    let mut lowerer = Lowerer::new(
        FileId(0),
        language,
        Some(&hole_map),
        None,
        &limits,
        est_nodes,
    );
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
        language,
        text: rewritten_text,
        nodes: lowerer.nodes,
        children: lowerer.children_buf,
        root: root_id,
        span_map: None,
        names: ImportedNames::default(),
    }
}

/// Detects top-level C++20 module directives (`export module ...;`, `module ...;`,
/// `export import ...;`, `import ...;`, `module :private;`) that `tree-sitter-cpp 0.23.4`
/// lacks grammar rules for.
///
/// Returns byte spans of matched directives so they are recorded as explicit
/// `UnsupportedLanguageConstruct` **Precision-tier gap**s rather than hard `SyntaxParseError`s.
fn find_cpp20_module_directives(text: &str) -> Vec<ByteSpan> {
    let bytes = text.as_bytes();
    let mut directives = Vec::new();
    let mut i = 0usize;
    let mut brace_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        // Line comment.
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment.
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // Raw string literal.
        if let Some(end) = scan_cpp_raw_string_end(bytes, i) {
            i = end;
            continue;
        }
        // Regular string/char literal.
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if brace_depth == 0 && (b.is_ascii_alphabetic() || b == b'_') {
            let line_start = text[..i].rfind('\n').map_or(0, |p| p + 1);
            let at_line_start = text[line_start..i].trim().is_empty();
            if at_line_start {
                let rest = &text[i..];
                if let Some(dir_len) = match_module_directive_prefix(rest) {
                    let line_end = rest
                        .find(';')
                        .map_or_else(|| rest.find('\n').unwrap_or(rest.len()), |semi| semi + 1);
                    let end = (i + line_end.max(dir_len)).min(text.len());
                    directives.push(ByteSpan::new(i as u32, end as u32));
                    i = end;
                    continue;
                }
            }
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            continue;
        }
        i += 1;
    }

    directives
}

fn match_module_directive_prefix(rest: &str) -> Option<usize> {
    let first_end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    let first = &rest[..first_end];
    match first {
        "module" => {
            let after = rest[first_end..].trim_start();
            if after.starts_with(';')
                || after.starts_with(':')
                || after
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            {
                Some(first_end)
            } else {
                None
            }
        }
        "import" => {
            let after = rest[first_end..].trim_start();
            if after.starts_with('<')
                || after.starts_with('"')
                || after.starts_with(':')
                || after
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            {
                Some(first_end)
            } else {
                None
            }
        }
        "export" => {
            let after_ws = rest[first_end..].trim_start();
            let ws_len = rest[first_end..].len() - after_ws.len();
            if after_ws.starts_with("module")
                && after_ws["module".len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_whitespace() || c == ';')
            {
                Some(first_end + ws_len + "module".len())
            } else if after_ws.starts_with("import")
                && after_ws["import".len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_whitespace() || c == '<' || c == '"' || c == ':')
            {
                Some(first_end + ws_len + "import".len())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// If a file contains any C++20 module directive, also collects leading `export` keyword spans
/// at brace depth 0 (`export int add(...)`, `export class Foo { ... }`) because `tree-sitter-cpp`
/// 0.23.4 has no `export` grammar rule and would otherwise emit bogus `SyntaxParseError`s.
fn find_cpp20_export_prefixes(text: &str) -> Vec<ByteSpan> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if brace_depth == 0 && b == b'e' {
            let line_start = text[..i].rfind('\n').map_or(0, |p| p + 1);
            if text[line_start..i].trim().is_empty() && text[i..].starts_with("export") {
                let after = text[i + "export".len()..].chars().next();
                if after.is_some_and(|c| c.is_ascii_whitespace()) {
                    out.push(ByteSpan::new(i as u32, (i + "export".len()) as u32));
                    i += "export".len();
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn spans_overlap(a: ByteSpan, b: ByteSpan) -> bool {
    a.start < b.end && b.start < a.end
}

struct Lowerer<'t, 'h, 's, 'l> {
    language: LanguageId,
    file_id: FileId,
    nodes: Vec<AstNode>,
    children_buf: Vec<AstNodeId>,
    hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
    span_map: Option<&'s SpanMap>,
    limits: &'l ParseLimits<'l>,
    module_spans: &'t [ByteSpan],
    incomplete: Vec<IncompleteSiteKey>,
    names: Names,
    saw_syntax_error: bool,
    node_budget_exceeded: bool,
    cancelled: bool,
    timed_out: bool,
    steps: u32,
}

impl<'t, 'h, 's, 'l> Lowerer<'t, 'h, 's, 'l> {
    fn new(
        file_id: FileId,
        language: LanguageId,
        hole_map: Option<&'h FxHashMap<ByteSpan, (u32, HoleKind)>>,
        span_map: Option<&'s SpanMap>,
        limits: &'l ParseLimits<'l>,
        node_cap: usize,
    ) -> Self {
        Self {
            file_id,
            language,
            nodes: Vec::with_capacity(node_cap),
            children_buf: Vec::with_capacity(node_cap),
            hole_map,
            span_map,
            limits,
            module_spans: &[],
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
    fn overlaps_module_directive(&self, span: ByteSpan) -> bool {
        self.module_spans.iter().any(|&ms| spans_overlap(ms, span))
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

    fn is_ambiguous_decl_or_ctor(&self, node: Node<'_>) -> bool {
        if self.language != LanguageId::Cpp || node.kind() != "declaration" {
            return false;
        }
        // Only treat declarations inside a function body (`compound_statement`) as candidate ctor calls.
        if node.parent().map(|p| p.kind()) != Some("compound_statement") {
            return false;
        }
        // Only treat declarations with a non-primitive type specifier as candidate ctor calls.
        let Some(ty) = node.child_by_field_name("type") else {
            return false;
        };
        if !matches!(
            ty.kind(),
            "type_identifier" | "qualified_identifier" | "template_type"
        ) {
            return false;
        }
        // `Widget w(tainted);` (most vexing parse -> `function_declarator`) or
        // `Widget w(arg);` / `Widget w{arg};` (`init_declarator` with `argument_list`/`initializer_list`).
        let mut cursor = node.walk();
        let mut declarators = node.children_by_field_name("declarator", &mut cursor);
        declarators.any(|decl| match decl.child_by_field_name("value") {
            Some(value) => matches!(value.kind(), "argument_list" | "initializer_list"),
            None => decl.kind() == "function_declarator",
        })
    }

    /// Whether `param` may be the argument `f(x)` of an object declared as `T a(f(x));`, which the
    /// grammar reads as a parameter that is a function returning `f`. It is a call wherever it
    /// stands, so that a pattern finds the parameter `U(V)` of a function in every place.
    fn is_call_as_parameter(&self, param: Node<'_>, depth: u32) -> bool {
        self.language == LanguageId::Cpp
            && !param.has_error()
            && matches!(value_as_parameter(param), Some((AstNodeKind::Call, _)))
            && self.may_be_value(param, depth)
    }

    fn may_be_value(&self, node: Node<'_>, depth: u32) -> bool {
        match value_as_parameter(node) {
            Some((AstNodeKind::Call, parts)) => {
                let mut args = parts[1..].iter();
                depth < self.limits.max_syntax_depth
                    && args.all(|&arg| self.may_be_value(arg, depth + 1))
            }
            Some(_) => true,
            // The `...` of a rule.
            None => self
                .hole_map
                .is_some_and(|holes| holes.contains_key(&node_span(node))),
        }
    }

    /// Lowers the expression that `node` is, or that the grammar reads as the parameter `node`.
    fn lower_value(
        &mut self,
        node: Node<'_>,
        parent: AstNodeId,
        depth: u32,
        out: &mut Vec<AstNodeId>,
    ) {
        let (kind, parts) = match value_as_parameter(node) {
            Some((AstNodeKind::Identifier, parts)) => {
                return self.lower_value(parts[0], parent, depth, out);
            }
            Some(value) => value,
            None => {
                // The grammar takes it for a type.
                self.names.note(node, VALUE);
                return self.lower_current(&mut node.walk(), parent, depth, out);
            }
        };
        let span = node_span(node);
        if self.check_abort(span) || !self.has_node_budget(span) {
            return;
        }
        let id = self.push_node(kind, span, Some(parent), AstNodeDetail::None);
        if kind == AstNodeKind::BinaryOp
            && let Some(op) = parts[1].parent().and_then(|product| product.child(0))
        {
            self.nodes[id.0 as usize].op_span = node_span(op);
        }
        let mut kids = Vec::new();
        for part in parts {
            self.lower_value(part, id, depth + 1, &mut kids);
        }
        self.set_children(id, &kids);
        out.push(id);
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
            let code = if self.overlaps_module_directive(span) {
                IncompleteCode::UnsupportedLanguageConstruct
            } else {
                self.saw_syntax_error = true;
                IncompleteCode::SyntaxParseError
            };
            self.record_site(span, code);
            let id = self.push_node(
                AstNodeKind::Opaque(code),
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
            let code = if self.overlaps_module_directive(span) {
                IncompleteCode::UnsupportedLanguageConstruct
            } else {
                self.saw_syntax_error = true;
                IncompleteCode::SyntaxParseError
            };
            self.record_site(span, code);
            let id = self.push_node(
                AstNodeKind::Opaque(code),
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

        // Skip comments and unnamed punctuation tokens (preserving key C++ specifier tokens via parent).
        // A rule's `...` can stand where the grammar reads an unnamed variadic token.
        let is_hole_token =
            kind_str == "..." && self.hole_map.is_some_and(|hm| hm.contains_key(&span));
        if kind_str == "comment" || (!node.is_named() && !is_hole_token) {
            return;
        }
        // Before the children, so that an outer node is noted first.
        let mut names = std::mem::take(&mut self.names);
        names.note_c(node, kind_str, |param| self.may_be_value(param, depth));
        self.names = names;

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

        // Skip statements that are strictly inside a detected C++20 module directive.
        if self.overlaps_module_directive(span) {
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
            out.push(id);
            return;
        }

        // Transparent wrappers.
        if kind_str == "parenthesized_expression" || kind_str == "argument_list" {
            self.lower_children(cursor, parent, depth + 1, out);
            return;
        }

        // Expression statement unwrapping (matching C & Python conventions for rule patterns).
        if kind_str == "expression_statement" {
            let mut inner = Vec::new();
            self.lower_children(cursor, parent, depth + 1, &mut inner);
            if inner.is_empty() {
                // `;` as the body of `parent`, which has a fixed number of parts. A syntax error
                // already takes the place of one.
                let kind = |id: AstNodeId| self.nodes[id.0 as usize].kind;
                let error = AstNodeKind::Opaque(IncompleteCode::SyntaxParseError);
                let is_body = matches!(kind(parent), AstNodeKind::If | AstNodeKind::Loop)
                    && !out.iter().any(|&part| kind(part) == error);
                if is_body && self.has_node_budget(span) {
                    let detail = AstNodeDetail::Jump(JumpKind::Pass);
                    out.push(self.push_node(AstNodeKind::ControlJump, span, Some(parent), detail));
                }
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

        if kind_str == "qualified_identifier" && !node.has_error() {
            // Each part of the name, with the `::` before it. A name with an error in it, such as
            // `EXPORT std::string f` for an unknown macro, keeps everything that is written.
            let mut parts = Vec::new();
            let mut colons = None;
            let mut rest = node;
            while rest.kind() == "qualified_identifier"
                && let Some(name) = rest.child_by_field_name("name")
            {
                parts.push((rest.child_by_field_name("scope"), colons));
                colons = rest.children(&mut rest.walk()).find(|n| n.kind() == "::");
                rest = name;
            }
            if colons.is_some() {
                parts.push((Some(rest), colons));
                self.lower_qualified_name(span.start, &parts, parent, depth, out);
                return;
            }
        }

        // Operator-bearing expressions.
        if matches!(
            kind_str,
            "binary_expression"
                | "unary_expression"
                | "pointer_expression"
                | "update_expression"
                | "assignment_expression"
                | "field_expression"
                | "qualified_identifier"
        ) {
            if !self.has_node_budget(span) {
                return;
            }
            let op_node = match kind_str {
                "qualified_identifier" => {
                    node.children(&mut node.walk()).find(|n| n.kind() == "::")
                }
                _ => node.child_by_field_name("operator"),
            };
            let op_span = op_node.map_or(ByteSpan::new(0, 0), node_span);
            let op_text = op_node.and_then(|n| {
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
                "field_expression" | "qualified_identifier" => AstNodeKind::Attribute,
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

        // `for_statement`: normalize to 4 positional slots `[init, cond, update, body]`.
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

        // `lambda_capture_specifier`: `&x` and `*this` become a declarator that starts at the mark,
        // as in a parameter list.
        if kind_str == "lambda_capture_specifier" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::Container,
                span,
                Some(parent),
                AstNodeDetail::Container(ContainerKind::Other),
            );
            let mut kids = Vec::new();
            let mut mark = None;
            for i in 0..node.child_count() {
                let Some(child) = node.child(i) else {
                    continue;
                };
                let child_span = node_span(child);
                if !child.is_named() {
                    mark = matches!(child.kind(), "&" | "*").then_some(child_span.start);
                    continue;
                }
                let mut child_cursor = child.walk();
                let Some(start) = mark.take().filter(|_| child.kind() != "comment") else {
                    self.lower_current(&mut child_cursor, id, depth + 1, &mut kids);
                    continue;
                };
                if !self.has_node_budget(span) {
                    return;
                }
                let declarator = self.push_node(
                    AstNodeKind::Container,
                    ByteSpan::new(start, child_span.end),
                    Some(id),
                    AstNodeDetail::Container(ContainerKind::DeclPointer),
                );
                let mut inner = Vec::new();
                self.lower_current(&mut child_cursor, declarator, depth + 2, &mut inner);
                self.set_children(declarator, &inner);
                kids.push(declarator);
            }
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // `for_range_loop`: `[type, declarator, right, body]`, after an optional initializer.
        if kind_str == "for_range_loop" {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::Loop,
                span,
                Some(parent),
                AstNodeDetail::Loop(LoopKind::For),
            );
            let mut kids = Vec::new();
            for field in ["initializer", "type", "declarator", "right", "body"] {
                if let Some(child_node) = node.child_by_field_name(field) {
                    let mut child_cursor = child_node.walk();
                    self.lower_current(&mut child_cursor, id, depth + 1, &mut kids);
                }
            }
            self.set_children(id, &kids);
            out.push(id);
            return;
        }

        // `case_statement`.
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

        // `declaration` that may actually be a constructor call (`Widget w(src);`).
        if self.is_ambiguous_decl_or_ctor(node) {
            if !self.has_node_budget(span) {
                return;
            }
            let id = self.push_node(
                AstNodeKind::AmbiguousDeclOrCtor,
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

        // Preprocessor directives (only in unpreprocessed `OriginalView`).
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

        // Leaf storage/type/method qualifiers (`static`, `extern`, `const`, `virtual`, `override`, `final`).
        if matches!(
            kind_str,
            "storage_class_specifier" | "type_qualifier" | "virtual_specifier"
        ) {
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

        // Explicit unmodeled C++20/C++17 constructs -> `Opaque` Precision-tier gap preserving children.
        if matches!(
            kind_str,
            "co_await_expression"
                | "co_return_statement"
                | "co_yield_statement"
                | "concept_definition"
                | "requires_clause"
                | "requires_expression"
                | "fold_expression"
                | "structured_binding_declarator"
        ) {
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

        // Check `template_function` / `template_method` inside a `call_expression`:
        // Keep its `span` so `pp_cfg` and `cpp_index` can strip `<...>` cleanly.
        let (ast_kind, detail) = match classify_kind(self.language, kind_str) {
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
            self.nodes[id.0 as usize].no_value = self.names.of_leaf(span, kind_str);
            out.push(id);
            return;
        }

        let id = self.push_node(ast_kind, span, Some(parent), detail);
        let mut kids = Vec::new();
        // Keywords that `cpp_cfg` and `cpp_index` read, though the grammar leaves them unnamed.
        let keyword = match kind_str {
            "function_definition" | "field_declaration" => "virtual",
            "using_declaration" => "namespace",
            _ => "",
        };
        if self.is_call_as_parameter(node, depth) {
            self.lower_value(node, id, depth + 1, &mut kids);
        } else {
            self.lower_children_and(keyword, cursor, id, depth + 1, &mut kids);
        }
        self.set_children(id, &kids);
        out.push(id);
    }

    /// Lowers `a::b::c`, which starts at `start`, as `c` in `a::b`: an `Attribute` with `::` as its
    /// operator. The grammar nests it the other way round. In `::a` the first part is `None`.
    fn lower_qualified_name(
        &mut self,
        start: u32,
        parts: &[(Option<Node<'_>>, Option<Node<'_>>)],
        parent: AstNodeId,
        depth: u32,
        out: &mut Vec<AstNodeId>,
    ) {
        let Some((&(Some(last), colons), scope)) = parts.split_last() else {
            return;
        };
        if scope.is_empty() {
            return self.lower_current(&mut last.walk(), parent, depth, out);
        }
        let span = ByteSpan::new(start, node_span(last).end);
        if depth > self.limits.max_syntax_depth {
            self.record_site(span, IncompleteCode::SyntaxDepthLimitExceeded);
            return;
        }
        if !self.has_node_budget(span) {
            return;
        }
        let id = self.push_node(
            AstNodeKind::Attribute,
            span,
            Some(parent),
            AstNodeDetail::None,
        );
        if let Some(colons) = colons {
            self.nodes[id.0 as usize].op_span = node_span(colons);
        }
        let mut kids = Vec::new();
        self.lower_qualified_name(start, scope, id, depth + 1, &mut kids);
        self.lower_current(&mut last.walk(), id, depth + 1, &mut kids);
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
        self.lower_children_and("", cursor, parent, depth, out);
    }

    /// Lowers the children, and an unnamed `keyword` among them as an operator.
    fn lower_children_and(
        &mut self,
        keyword: &str,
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
                let node = cursor.node();
                if !keyword.is_empty() && !node.is_named() && node.kind() == keyword {
                    let span = node_span(node);
                    let id = self.push_node(
                        AstNodeKind::Operator,
                        span,
                        Some(parent),
                        AstNodeDetail::None,
                    );
                    out.push(id);
                } else {
                    let outer = self.names.enter_c(node);
                    self.lower_current(cursor, parent, depth, out);
                    self.names.scope = outer;
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
            cursor.goto_parent();
        }
    }
}

fn lower_tree(
    language: LanguageId,
    file_id: FileId,
    text: Arc<str>,
    root: Node<'_>,
    span_map: Option<Arc<SpanMap>>,
    limits: &ParseLimits<'_>,
) -> LoweredFile {
    let mut module_spans = match language {
        LanguageId::Cpp => find_cpp20_module_directives(&text),
        _ => Vec::new(),
    };
    let has_module_directives = !module_spans.is_empty();
    if has_module_directives {
        for es in find_cpp20_export_prefixes(&text) {
            if !module_spans.iter().any(|&ms| spans_overlap(ms, es)) {
                module_spans.push(es);
            }
        }
    }
    let est_nodes = root
        .descendant_count()
        .min(limits.max_syntax_nodes as usize)
        .min(65_536);
    let mut lowerer = Lowerer::new(
        file_id,
        language,
        None,
        span_map.as_deref(),
        limits,
        est_nodes,
    );
    lowerer.module_spans = &module_spans;

    // Emit one site-deduplicated Precision-tier gap per detected C++20 module directive.
    for &ms in &module_spans {
        lowerer.record_site(ms, IncompleteCode::UnsupportedLanguageConstruct);
    }

    let root_span = node_span(root);
    let root_id = lowerer.push_node(AstNodeKind::Module, root_span, None, AstNodeDetail::None);

    // The root is an error itself where the file as a whole could not be read.
    lowerer.names.scope.lost = root.is_error();
    let mut cursor = root.walk();
    let mut kids = Vec::new();
    lowerer.lower_children(&mut cursor, root_id, 1, &mut kids);
    lowerer.set_children(root_id, &kids);

    if root.has_error()
        && !lowerer.saw_syntax_error
        && !has_module_directives
        && !lowerer.cancelled
        && !lowerer.timed_out
    {
        lowerer.record_site(root_span, IncompleteCode::SyntaxParseError);
    }

    let incomplete = lowerer.incomplete;
    let cancelled = lowerer.cancelled;
    let timed_out = lowerer.timed_out;
    let nodes = lowerer.nodes;
    let children = lowerer.children_buf;

    LoweredFile {
        ast: NormalizedAst {
            file: file_id,
            language,
            text,
            nodes,
            children,
            root: root_id,
            span_map,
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

fn classify_kind(language: LanguageId, kind: &str) -> Option<(AstNodeKind, AstNodeDetail)> {
    Some(match kind {
        "compound_statement" => (AstNodeKind::Block, AstNodeDetail::None),
        "declaration_list" | "field_declaration_list" if language == LanguageId::Cpp => {
            (AstNodeKind::Block, AstNodeDetail::None)
        }
        "function_definition" => (AstNodeKind::FunctionDef, AstNodeDetail::None),
        "class_specifier" => (AstNodeKind::ClassDef, AstNodeDetail::None),
        "struct_specifier" if language == LanguageId::Cpp => {
            (AstNodeKind::ClassDef, AstNodeDetail::None)
        }
        "declaration" => (AstNodeKind::Declaration, AstNodeDetail::None),
        "init_declarator" => (AstNodeKind::Assign, AstNodeDetail::None),
        "parameter_list" => (AstNodeKind::Parameters, AstNodeDetail::None),
        "parameter_declaration"
        | "variadic_parameter"
        | "optional_parameter_declaration"
        | "variadic_parameter_declaration" => (AstNodeKind::Parameter, AstNodeDetail::None),
        "call_expression" => (AstNodeKind::Call, AstNodeDetail::None),
        "new_expression" => (AstNodeKind::Call, AstNodeDetail::None),
        "delete_expression" => (AstNodeKind::Delete, AstNodeDetail::None),
        "subscript_expression" => (AstNodeKind::Subscript, AstNodeDetail::None),
        "cast_expression" => (AstNodeKind::Cast, AstNodeDetail::None),
        "conditional_expression" => (AstNodeKind::Conditional, AstNodeDetail::None),
        "return_statement" => (AstNodeKind::Return, AstNodeDetail::None),
        "throw_statement" => (AstNodeKind::Raise, AstNodeDetail::None),
        "try_statement" => (AstNodeKind::Try, AstNodeDetail::None),
        "catch_clause" => (AstNodeKind::Except, AstNodeDetail::None),
        "using_declaration" => (AstNodeKind::Import, AstNodeDetail::None),
        "lambda_expression" => (AstNodeKind::Lambda, AstNodeDetail::None),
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
        "pointer_declarator"
        | "abstract_pointer_declarator"
        | "pointer_type_declarator"
        | "reference_declarator"
        | "abstract_reference_declarator" => (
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
        // Only in C; C++ classes and their members are lowered above.
        "struct_specifier"
        | "field_declaration_list"
        | "declaration_list"
        | "namespace_definition"
        | "namespace_alias_definition"
        | "base_class_clause"
        | "access_specifier"
        | "template_declaration"
        | "template_parameter_list"
        | "template_argument_list"
        | "template_instantiation"
        | "type_parameter_declaration"
        | "optional_type_parameter_declaration"
        | "variadic_type_parameter_declaration"
        | "template_template_parameter_declaration"
        | "field_initializer_list"
        | "field_initializer"
        | "condition_clause"
        | "init_statement"
        | "alias_declaration"
        | "union_specifier"
        | "enum_specifier"
        | "type_definition"
        | "type_descriptor"
        | "enumerator_list"
        | "enumerator"
        | "compound_literal_expression"
        | "field_designator"
        | "subscript_designator"
        | "bitfield_clause"
        | "attribute_specifier"
        | "attribute_declaration"
        | "attributed_statement"
        | "attributed_declarator"
        | "linkage_specification"
        | "extension_expression"
        | "friend_declaration"
        | "explicit_function_specifier"
        | "pure_virtual_clause"
        | "default_method_clause"
        | "delete_method_clause"
        | "noexcept"
        | "throw_specifier"
        | "ref_qualifier"
        | "trailing_return_type"
        | "static_assert_declaration"
        | "new_declarator"
        | "subscript_argument_list"
        | "lambda_capture_specifier"
        | "lambda_capture_initializer"
        | "lambda_default_capture"
        | "parameter_pack_expansion"
        | "variadic_declarator"
        | "operator_cast"
        | "dependent_name"
        | "dependent_type"
        | "alignas_qualifier"
        | "ms_declspec_modifier"
        | "ms_call_modifier" => (
            AstNodeKind::Container,
            AstNodeDetail::Container(ContainerKind::Other),
        ),
        "identifier"
        | "field_identifier"
        | "statement_identifier"
        | "type_identifier"
        | "namespace_identifier"
        | "nested_namespace_specifier"
        | "primitive_type"
        | "sized_type_specifier"
        | "placeholder_type_specifier"
        | "destructor_name"
        | "operator_name"
        | "template_function"
        | "template_method"
        | "template_type"
        | "this" => (AstNodeKind::Identifier, AstNodeDetail::None),
        "string_literal"
        | "concatenated_string"
        | "char_literal"
        | "raw_string_literal"
        | "user_defined_literal" => (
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
        "null" | "nullptr" => (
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

/// The expression `x`, `f(x)`, `x[i]` or `x * y` that `node` can also be if the grammar reads it as
/// a parameter: its kind and what it is made of. Each argument of a call is a parameter again.
fn value_as_parameter<'t>(node: Node<'t>) -> Option<(AstNodeKind, Vec<Node<'t>>)> {
    if node.kind() != "parameter_declaration" {
        return None;
    }
    let name = node.child_by_field_name("type")?;
    let is_name = matches!(
        name.kind(),
        "type_identifier" | "qualified_identifier" | "template_type"
    );
    if !is_name {
        return None;
    }
    // Without comments.
    let parts_of = |node: Node<'t>| -> Vec<Node<'t>> {
        let mut cursor = node.walk();
        let parts = node.children(&mut cursor).filter(|part| !part.is_extra());
        parts
            .filter(|part| part.is_named() || part.kind() == "...")
            .collect()
    };
    let Some(declarator) = node.child_by_field_name("declarator") else {
        return (parts_of(node).len() == 1).then(|| (AstNodeKind::Identifier, vec![name]));
    };
    // Anything else, such as `const`, is only written for a type.
    let (2, &[inner]) = (parts_of(node).len(), &parts_of(declarator)[..]) else {
        return None;
    };
    match (declarator.kind(), inner.kind()) {
        ("abstract_function_declarator", "parameter_list") => {
            Some((AstNodeKind::Call, [vec![name], parts_of(inner)].concat()))
        }
        ("abstract_array_declarator", _) => Some((AstNodeKind::Subscript, vec![name, inner])),
        ("pointer_declarator" | "reference_declarator", "identifier") => {
            Some((AstNodeKind::BinaryOp, vec![name, inner]))
        }
        _ => None,
    }
}
