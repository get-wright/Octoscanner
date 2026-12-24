//! Go `FileSymbols` side-table overlay and `NormalizedAst -> FunctionCfg` lowering
//! (Public IR Seam #2 per ADR 0004).
//!
//! Models Go block scoping, short var decls (`:=`), `var` specs, reassignments,
//! multi-return assignments, blank identifier `_`, local `&x` / `*p` aliasing,
//! `if` init statements, `switch`/`type switch` (no implicit fallthrough; explicit
//! `fallthrough`), `for` (3-clause, condition, infinite, `range`), labeled
//! `break`/`continue`, `goto`, `defer` (eager arg evaluation + LIFO cleanup blocks
//! before return/exit), `AmbiguousCallOrCast`, and `Opaque` nodes (emitting
//! `PrecisionTierGap` on unmodeled concurrency/closure constructs).

use crate::chain::{subtree, unfollowed_index};
use crate::python_cfg::compute_temp_liveness;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, BasicBlock, BasicBlockId, ByteSpan, CallInstr,
    CallTarget, CallableId, ClauseKind, ContainerKind, EdgeKind, FileCfgs, FileId, FileSymbols,
    FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteSiteKey, JumpKind, Lval, LvalOffset,
    NormalizedAst, OriginSpan, Rval, RvalKind, ScopeId, ScopeInfo, SymbolId, SymbolInfo, TempId,
    Terminator, VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};

struct LoweringCtx<'a> {
    ast: &'a NormalizedAst,
    file_id: FileId,
    next_callable: u32,
    incomplete: Vec<IncompleteSiteKey>,
    cfgs: Vec<FunctionCfg>,
}

/// Lowers a Go file's declarations, functions, methods, and `func` literals into
/// immutable [`FileSymbols`] and per-callable [`FunctionCfg`]s.
pub fn lower_file_to_cfgs(ast: &NormalizedAst, file_id: FileId) -> FileCfgs {
    let mut resolver = SymbolResolver::new(file_id, ast);
    let pkg_scope = resolver.push_scope(None, true, None);
    let root_children = ast.child_ids(ast.root).to_vec();

    // Collect package-level declarations so functions/methods can see package vars.
    resolver.collect_package_decls(pkg_scope, &root_children);

    let mut ctx = LoweringCtx {
        ast,
        file_id,
        next_callable: 0,
        incomplete: Vec::new(),
        cfgs: Vec::new(),
    };

    // Lower top-level var/const initializers into a package init CFG if any exist.
    let top_inits: Vec<AstNodeId> = root_children
        .iter()
        .copied()
        .filter(|&id| {
            matches!(
                ast.node(id).kind,
                AstNodeKind::Declaration | AstNodeKind::Assign
            )
        })
        .collect();
    if top_inits.iter().any(|&id| contains_assign(ast, id)) {
        let init_callable = CallableId(ctx.next_callable);
        ctx.next_callable += 1;
        resolver.symbols.scopes[pkg_scope.0 as usize].callable = Some(init_callable);
        let mut builder = CfgBuilder::new(
            FnHeader {
                callable: init_callable,
                name: Some("<init>".to_string()),
                node: ast.root,
                params: Vec::new(),
            },
            ast,
            file_id,
            &mut resolver,
        );
        builder.lower_stmts(&top_inits);
        let nested_lambdas = std::mem::take(&mut builder.nested_lambdas);
        ctx.cfgs.push(builder.finish());
        lower_discovered_lambdas(&mut ctx, nested_lambdas, &mut resolver);
    }

    // Lower every top-level function declaration and method declaration.
    for &id in &root_children {
        if ast.node(id).kind == AstNodeKind::FunctionDef {
            let mut nested_lambdas = Vec::new();
            let callable = CallableId(ctx.next_callable);
            ctx.next_callable += 1;
            let cfg = lower_function_or_method(
                &ctx,
                callable,
                id,
                pkg_scope,
                &mut resolver,
                &mut nested_lambdas,
            );
            ctx.cfgs.push(cfg);
            lower_discovered_lambdas(&mut ctx, nested_lambdas, &mut resolver);
        }
    }

    crate::chain::record_cfg_facts(&mut ctx.cfgs, ast, &resolver.symbols);
    FileCfgs {
        file: file_id,
        symbols: resolver.symbols,
        cfgs: ctx.cfgs,
        incomplete: ctx.incomplete,
    }
}

fn contains_assign(ast: &NormalizedAst, id: AstNodeId) -> bool {
    if ast.node(id).kind == AstNodeKind::Assign {
        return true;
    }
    ast.child_ids(id).iter().any(|&c| contains_assign(ast, c))
}

fn lower_discovered_lambdas<'a>(
    ctx: &mut LoweringCtx<'a>,
    mut queue: Vec<(AstNodeId, ScopeId)>,
    resolver: &mut SymbolResolver<'a>,
) {
    while !queue.is_empty() {
        let batch = std::mem::take(&mut queue);
        for (lambda_id, parent_scope) in batch {
            let callable = CallableId(ctx.next_callable);
            ctx.next_callable += 1;
            let cfg =
                lower_func_literal(ctx, callable, lambda_id, parent_scope, resolver, &mut queue);
            ctx.cfgs.push(cfg);
        }
    }
}

fn lower_function_or_method<'a>(
    ctx: &LoweringCtx<'a>,
    callable: CallableId,
    fn_id: AstNodeId,
    parent_scope: ScopeId,
    resolver: &mut SymbolResolver<'a>,
    nested_lambdas: &mut Vec<(AstNodeId, ScopeId)>,
) -> FunctionCfg {
    let ast = ctx.ast;
    let file_id = ctx.file_id;
    let fn_scope = resolver.push_scope(Some(parent_scope), false, Some(callable));
    let kids = ast.child_ids(fn_id);

    // Go `method_declaration` has `[receiver(Parameters), name(Identifier), params(Parameters), ...]`
    // whereas `function_declaration` has `[name(Identifier), optional type_params, params(Parameters), ...]`.
    let is_method = kids
        .first()
        .is_some_and(|&c| ast.node(c).kind == AstNodeKind::Parameters);

    let mut name = None;
    let mut recv_node = None;
    let mut params_node = None;
    let mut result_node = None;
    let mut body_node = None;
    let mut param_lists_seen = 0usize;

    for &kid in kids {
        match ast.node(kid).kind {
            AstNodeKind::Identifier if name.is_none() => {
                name = Some(ast.node_text(kid).to_string());
            }
            AstNodeKind::Parameters => {
                if is_method && param_lists_seen == 0 {
                    recv_node = Some(kid);
                } else if params_node.is_none() {
                    params_node = Some(kid);
                } else if result_node.is_none() {
                    result_node = Some(kid);
                }
                param_lists_seen += 1;
            }
            AstNodeKind::Block => {
                body_node = Some(kid);
            }
            _ => {}
        }
    }

    let mut param_syms = Vec::new();
    if let Some(rn) = recv_node {
        collect_go_params(ast, rn, fn_scope, resolver, &mut param_syms, true);
    }
    if let Some(pn) = params_node {
        collect_go_params(ast, pn, fn_scope, resolver, &mut param_syms, true);
    }
    // Named return values live in the function scope as locals in Go.
    let mut named_results = Vec::new();
    if let Some(res_n) = result_node {
        collect_go_params(ast, res_n, fn_scope, resolver, &mut named_results, false);
    }
    resolver
        .symbols
        .callable_params
        .insert(callable, param_syms.clone());

    let body_stmts = body_node
        .map(|b| ast.child_ids(b).to_vec())
        .unwrap_or_default();

    let mut builder = CfgBuilder::new(
        FnHeader {
            callable,
            name,
            node: fn_id,
            params: param_syms,
        },
        ast,
        file_id,
        resolver,
    );
    builder.named_results = named_results;
    builder.lower_stmts(&body_stmts);
    nested_lambdas.append(&mut builder.nested_lambdas);
    let cfg = builder.finish();
    resolver.pop_scope();
    cfg
}

fn lower_func_literal<'a>(
    ctx: &LoweringCtx<'a>,
    callable: CallableId,
    lambda_id: AstNodeId,
    parent_scope: ScopeId,
    resolver: &mut SymbolResolver<'a>,
    nested_lambdas: &mut Vec<(AstNodeId, ScopeId)>,
) -> FunctionCfg {
    let ast = ctx.ast;
    let file_id = ctx.file_id;
    let around = resolver.current;
    let fn_scope = resolver.push_scope(Some(parent_scope), false, Some(callable));
    let kids = ast.child_ids(lambda_id);
    let mut params_node = None;
    let mut result_node = None;
    let mut body_node = None;
    for &kid in kids {
        match ast.node(kid).kind {
            AstNodeKind::Parameters if params_node.is_none() => params_node = Some(kid),
            AstNodeKind::Parameters => result_node = Some(kid),
            AstNodeKind::Block => body_node = Some(kid),
            _ => {}
        }
    }
    let mut param_syms = Vec::new();
    if let Some(pn) = params_node {
        collect_go_params(ast, pn, fn_scope, resolver, &mut param_syms, true);
    }
    let mut named_results = Vec::new();
    if let Some(res_n) = result_node {
        collect_go_params(ast, res_n, fn_scope, resolver, &mut named_results, false);
    }
    resolver
        .symbols
        .callable_params
        .insert(callable, param_syms.clone());

    let body_stmts = body_node
        .map(|b| ast.child_ids(b).to_vec())
        .unwrap_or_default();

    let mut builder = CfgBuilder::new(
        FnHeader {
            callable,
            name: None,
            node: lambda_id,
            params: param_syms,
        },
        ast,
        file_id,
        resolver,
    );
    builder.named_results = named_results;
    builder.lower_stmts(&body_stmts);
    nested_lambdas.append(&mut builder.nested_lambdas);
    let cfg = builder.finish();
    resolver.current = around;
    cfg
}

/// Collects Go parameter names from a `parameter_list`.
///
/// Handles grouped names like `func f(a, b string)` where multiple `Identifier`s
/// precede a single trailing type node (in `tree-sitter-go`, parameter names have
/// `Identifier` kind and types like `string` are `type_identifier` — also `Identifier`
/// in `NormalizedAst`!). For `parameter_declaration` with N children:
/// - If `N >= 2`, children `0..N-1` are parameter names and the last child is the type!
/// - If `N == 1`, it's an unnamed typed parameter (when `include_unnamed` is true, emit a
///   placeholder `SymbolId` so positional parameter indices stay 1-to-1 with call arguments).
fn collect_go_params(
    ast: &NormalizedAst,
    params_node: AstNodeId,
    scope: ScopeId,
    resolver: &mut SymbolResolver<'_>,
    out: &mut Vec<SymbolId>,
    include_unnamed: bool,
) {
    for &child in ast.child_ids(params_node) {
        if ast.node(child).kind != AstNodeKind::Parameter {
            continue;
        }
        let pkids = ast.child_ids(child);
        if pkids.is_empty() {
            continue;
        }
        if pkids.len() == 1 {
            if include_unnamed {
                out.push(resolver.define_anonymous_param(scope, child));
            }
            continue;
        }
        for &name_node in &pkids[..pkids.len() - 1] {
            if ast.node(name_node).kind == AstNodeKind::Identifier {
                if ast.node_text(name_node) == "_" {
                    if include_unnamed {
                        out.push(resolver.define_anonymous_param(scope, name_node));
                    }
                } else {
                    let sym = resolver.define_local(scope, name_node, true);
                    out.push(sym);
                }
            }
        }
    }
}

/// How the file spells the function it calls: `f`, `x.f` or `pkg.f`. In the CFG, `pkg` is replaced
/// by the path it is imported from.
pub(crate) fn spelled_callee(ast: &NormalizedAst, callee: AstNodeId) -> String {
    match (ast.node(callee).kind, ast.child_ids(callee)) {
        (AstNodeKind::Attribute, &[obj, field, ..]) => {
            format!("{}.{}", ast.node_text(obj), ast.node_text(field))
        }
        _ => ast.node_text(callee).to_string(),
    }
}

struct SymbolResolver<'a> {
    ast: &'a NormalizedAst,
    symbols: FileSymbols,
    /// The names each scope of [`FileSymbols::scopes`] declares, with the position each is visible
    /// from.
    locals: Vec<FxHashMap<String, (SymbolId, u32)>>,
    current: ScopeId,
    pkg_scope: ScopeId,
    /// The path of each imported package, by the name the file uses for it.
    imports: FxHashMap<String, String>,
}

impl<'a> SymbolResolver<'a> {
    fn new(file_id: FileId, ast: &'a NormalizedAst) -> Self {
        Self {
            ast,
            symbols: FileSymbols {
                file: file_id,
                ..FileSymbols::default()
            },
            locals: Vec::new(),
            current: ScopeId(0),
            pkg_scope: ScopeId(0),
            imports: crate::go_index::named_imports(ast),
        }
    }

    fn push_scope(
        &mut self,
        parent: Option<ScopeId>,
        is_module: bool,
        callable: Option<CallableId>,
    ) -> ScopeId {
        let id = ScopeId(self.symbols.scopes.len() as u32);
        self.symbols.scopes.push(ScopeInfo {
            id,
            parent,
            is_module,
            callable,
        });
        if is_module {
            self.pkg_scope = id;
        }
        self.locals.push(FxHashMap::default());
        self.current = id;
        id
    }

    fn pop_scope(&mut self) {
        let parent = self.symbols.scopes[self.current.0 as usize].parent;
        self.current = parent.unwrap_or(self.pkg_scope);
    }

    fn current_scope(&self) -> ScopeId {
        self.current
    }

    fn define_local(&mut self, scope: ScopeId, node: AstNodeId, is_param: bool) -> SymbolId {
        let name = self.ast.node_text(node).to_string();
        if let Some(&(existing, _)) = self.locals[scope.0 as usize].get(&name) {
            self.symbols.node_symbols.insert(node, existing);
            return existing;
        }
        let is_global = scope == self.pkg_scope;
        let id = SymbolId(self.symbols.symbols.len() as u32);
        self.symbols.symbols.push(SymbolInfo {
            id,
            name: name.clone(),
            scope,
            is_param,
            is_global,
            def_span: self.ast.node(node).span,
        });
        let from = self.visible_from(node);
        self.locals[scope.0 as usize].insert(name, (id, from));
        self.symbols.node_symbols.insert(node, id);
        id
    }

    fn define_anonymous_param(&mut self, scope: ScopeId, node: AstNodeId) -> SymbolId {
        let id = SymbolId(self.symbols.symbols.len() as u32);
        self.symbols.symbols.push(SymbolInfo {
            id,
            name: "_".to_string(),
            scope,
            is_param: true,
            is_global: false,
            def_span: self.ast.node(node).span,
        });
        id
    }

    /// Where the variable declared by `name` becomes visible: after the declaration, whose own
    /// values name what was there before.
    fn visible_from(&self, name: AstNodeId) -> u32 {
        let mut at = name;
        while let Some(parent) = self.ast.node(at).parent {
            let node = self.ast.node(parent);
            match (node.kind, &node.detail) {
                (AstNodeKind::Assign, _) | (_, AstNodeDetail::Clause(ClauseKind::Range)) => {
                    return node.span.end;
                }
                (AstNodeKind::Container, _) => at = parent,
                _ => break,
            }
        }
        self.ast.node(name).span.start
    }

    /// The variable that the identifier `node` names in the current scope.
    fn lookup(&self, node: AstNodeId) -> Option<(SymbolId, bool)> {
        let name = self.ast.node_text(node);
        let at = self.ast.node(node).span.start;
        let mut scope = Some(self.current);
        while let Some(id) = scope {
            if let Some(&(sym, from)) = self.locals[id.0 as usize].get(name) {
                let info = self.symbols.symbol(sym);
                // The body of a function literal is lowered after the code that follows it, whose
                // variables it does not see.
                if info.is_global || from <= at {
                    return Some((sym, info.is_global));
                }
            }
            scope = self.symbols.scopes[id.0 as usize].parent;
        }
        None
    }

    fn resolve_or_define_in_current(&mut self, node: AstNodeId) -> Option<(SymbolId, bool)> {
        let name = self.ast.node_text(node);
        if name == "_" {
            return None;
        }
        if let Some(found) = self.lookup(node) {
            self.symbols.node_symbols.insert(node, found.0);
            return Some(found);
        }
        let scope = self.current_scope();
        let sym = self.define_local(scope, node, false);
        let is_global = scope == self.pkg_scope;
        Some((sym, is_global))
    }

    fn resolve_read(&mut self, node: AstNodeId) -> Option<(SymbolId, bool)> {
        let name = self.ast.node_text(node);
        if name == "_" {
            return None;
        }
        if let Some(found) = self.lookup(node) {
            self.symbols.node_symbols.insert(node, found.0);
            return Some(found);
        }
        None
    }

    fn collect_package_decls(&mut self, pkg_scope: ScopeId, stmts: &[AstNodeId]) {
        for &id in stmts {
            match self.ast.node(id).kind {
                AstNodeKind::Declaration => {
                    let kids = self.ast.child_ids(id).to_vec();
                    self.collect_package_decls(pkg_scope, &kids);
                }
                AstNodeKind::Assign => {
                    if let Some(&lhs) = self.ast.child_ids(id).first() {
                        self.define_lhs_idents(pkg_scope, lhs);
                    }
                }
                AstNodeKind::Identifier => {
                    let name = self.ast.node_text(id);
                    if name != "_" {
                        self.define_local(pkg_scope, id, false);
                    }
                }
                _ => {}
            }
        }
    }

    fn define_lhs_idents(&mut self, scope: ScopeId, lhs: AstNodeId) {
        match self.ast.node(lhs).kind {
            AstNodeKind::Identifier => {
                if self.ast.node_text(lhs) != "_" {
                    self.define_local(scope, lhs, false);
                }
            }
            AstNodeKind::Container => {
                let kids = self.ast.child_ids(lhs).to_vec();
                for k in kids {
                    if self.ast.node(k).kind == AstNodeKind::Identifier
                        && self.ast.node_text(k) != "_"
                    {
                        self.define_local(scope, k, false);
                    }
                }
            }
            _ => {}
        }
    }
}

struct FnHeader {
    callable: CallableId,
    name: Option<String>,
    node: AstNodeId,
    params: Vec<SymbolId>,
}

#[derive(Clone)]
struct DeferredCall {
    origin_ast: Option<AstNodeId>,
    origin: OriginSpan,
    callee: CallTarget,
    receiver: Option<Rval>,
    args: Vec<Rval>,
    conditional: bool,
}

#[derive(Clone)]
struct BreakTarget {
    label: Option<String>,
    break_bb: BasicBlockId,
    continue_bb: Option<BasicBlockId>,
}

struct CfgBuilder<'a, 'r> {
    ast: &'a NormalizedAst,
    file_id: FileId,
    callable: CallableId,
    name: Option<String>,
    node: AstNodeId,
    params: Vec<SymbolId>,
    resolver: &'r mut SymbolResolver<'a>,
    blocks: Vec<BasicBlock>,
    edges: Vec<(BasicBlockId, BasicBlockId, EdgeKind)>,
    current_bb: BasicBlockId,
    exit_bb: BasicBlockId,
    next_instr: u32,
    next_temp: u32,
    next_bb: u32,
    terminated: bool,
    exited_via_return: bool,
    break_targets: Vec<BreakTarget>,
    labels: FxHashMap<String, BasicBlockId>,
    defers: Vec<DeferredCall>,
    /// Straight-line local pointer alias map (`p -> Some(x)` when `p := &x` in this block).
    /// Cleared at block boundaries and joins to stay sound.
    ptr_aliases: FxHashMap<SymbolId, SymbolId>,
    /// A pointer that a literal captures, and what it points to.
    unfollowed: std::collections::BTreeMap<VarBase, ByteSpan>,
    nested_lambdas: Vec<(AstNodeId, ScopeId)>,
    /// Named result variables, returned by a bare `return`.
    named_results: Vec<SymbolId>,
    written_through: std::collections::BTreeSet<SymbolId>,
}

impl<'a, 'r> CfgBuilder<'a, 'r> {
    fn new(
        header: FnHeader,
        ast: &'a NormalizedAst,
        file_id: FileId,
        resolver: &'r mut SymbolResolver<'a>,
    ) -> Self {
        let entry = BasicBlockId(0);
        let exit = BasicBlockId(1);
        let blocks = vec![
            BasicBlock {
                id: entry,
                instrs: Vec::new(),
                terminator: Terminator::Unreachable,
            },
            BasicBlock {
                id: exit,
                instrs: Vec::new(),
                terminator: Terminator::Return(None),
            },
        ];
        Self {
            ast,
            file_id,
            callable: header.callable,
            name: header.name,
            node: header.node,
            params: header.params,
            resolver,
            blocks,
            edges: Vec::new(),
            current_bb: entry,
            exit_bb: exit,
            next_instr: 0,
            next_temp: 0,
            next_bb: 2,
            terminated: false,
            exited_via_return: false,
            break_targets: Vec::new(),
            labels: FxHashMap::default(),
            defers: Vec::new(),
            ptr_aliases: FxHashMap::default(),
            unfollowed: Default::default(),
            nested_lambdas: Vec::new(),
            named_results: Vec::new(),
            written_through: Default::default(),
        }
    }

    fn new_block(&mut self) -> BasicBlockId {
        let id = BasicBlockId(self.next_bb);
        self.next_bb += 1;
        self.blocks.push(BasicBlock {
            id,
            instrs: Vec::new(),
            terminator: Terminator::Unreachable,
        });
        id
    }

    fn switch_to(&mut self, bb: BasicBlockId) {
        self.current_bb = bb;
        self.terminated = false;
        self.exited_via_return = false;
        self.ptr_aliases.clear();
    }

    fn label_block(&mut self, name: &str) -> BasicBlockId {
        if let Some(&bb) = self.labels.get(name) {
            return bb;
        }
        let bb = self.new_block();
        self.labels.insert(name.to_string(), bb);
        bb
    }

    fn add_edge(&mut self, from: BasicBlockId, to: BasicBlockId, kind: EdgeKind) {
        self.edges.push((from, to, kind));
    }

    fn terminate_goto(&mut self, target: BasicBlockId, kind: EdgeKind) {
        if self.terminated {
            return;
        }
        let from = self.current_bb;
        self.blocks[from.0 as usize].terminator = Terminator::Goto(target);
        self.add_edge(from, target, kind);
        self.terminated = true;
    }

    fn terminate_branch(&mut self, cond: Rval, then_bb: BasicBlockId, else_bb: BasicBlockId) {
        if self.terminated {
            return;
        }
        let from = self.current_bb;
        self.blocks[from.0 as usize].terminator = Terminator::Branch {
            cond: Box::new(cond),
            then_bb,
            else_bb,
        };
        self.add_edge(from, then_bb, EdgeKind::BranchTrue);
        self.add_edge(from, else_bb, EdgeKind::BranchFalse);
        self.terminated = true;
    }

    fn terminate_return(&mut self, val: Option<Rval>) {
        if self.terminated {
            return;
        }
        let from = self.current_bb;
        self.blocks[from.0 as usize].terminator = Terminator::Return(val.map(Box::new));
        self.add_edge(from, self.exit_bb, EdgeKind::Normal);
        self.terminated = true;
        self.exited_via_return = true;
    }

    fn fresh_temp(&mut self) -> TempId {
        let id = TempId(self.next_temp);
        self.next_temp += 1;
        id
    }

    fn emit(
        &mut self,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
        is_statement_step: bool,
        is_synthetic: bool,
        kind: IlInstrKind,
    ) -> IlNodeId {
        let id = IlNodeId(self.next_instr);
        self.next_instr += 1;
        self.blocks[self.current_bb.0 as usize]
            .instrs
            .push(IlInstr {
                id,
                origin_ast,
                origin,
                is_statement_step,
                is_synthetic,
                kind,
            });
        id
    }

    fn finish(mut self) -> FunctionCfg {
        if !self.terminated {
            self.emit_defer_cleanup();
            if !self.terminated {
                self.terminate_goto(self.exit_bb, EdgeKind::Normal);
            }
        }
        let (live_out_words, live_out) =
            compute_temp_liveness(&self.blocks, &self.edges, self.next_temp);
        FunctionCfg {
            param_spans: Vec::new(),
            callable: self.callable,
            file: self.file_id,
            name: self.name,
            origin: self.ast.origin_span(self.node),
            params: self.params,
            entry: BasicBlockId(0),
            exit: self.exit_bb,
            blocks: self.blocks,
            edges: self.edges,
            temp_count: self.next_temp,
            live_out_words,
            live_out,
            indirect_call_targets: std::collections::BTreeMap::new(),
            chain_bases: Default::default(),
            whole_args: Default::default(),
            written_through: self.written_through,
            unfollowed: self.unfollowed,
            nesting: Default::default(),
            origin_ast: Some(self.node),
        }
    }

    /// Lowers the `expr` of `return expr` into the named results, and returns their value.
    fn assign_named_results(&mut self, expr: AstNodeId) -> Option<Rval> {
        let values = if self.ast.node(expr).detail == AstNodeDetail::Container(ContainerKind::Tuple)
        {
            self.ast.child_ids(expr).to_vec()
        } else {
            vec![expr]
        };
        let mut values: Vec<Rval> = values
            .into_iter()
            .map(|value| {
                let rv = self.lower_expr(value, false);
                self.capture_defer_arg(rv)
            })
            .collect();
        let results = self.named_results.clone();
        // `return f()` gives every result a value, and a result named `_` is not in `results`.
        let mut unnamed = None;
        if values.len() != results.len() {
            let all = Rval::new(
                Some(expr),
                self.ast.origin_span(expr),
                RvalKind::Container(values),
            );
            values = vec![all.clone(); results.len()];
            unnamed = Some(all);
        }
        for (sym, value) in results.into_iter().zip(values) {
            let dst = Lval::local(sym, value.origin_ast, value.origin);
            let kind = IlInstrKind::Assign {
                dst,
                src: value.clone(),
            };
            self.emit(value.origin_ast, value.origin, false, true, kind);
        }
        let origin = self.ast.origin_span(expr);
        let mut returned = self.named_results_rval(origin)?;
        if let Some(unnamed) = unnamed {
            let all = RvalKind::Container(vec![returned, unnamed]);
            returned = Rval::new(Some(expr), origin, all);
        }
        returned.origin_ast = Some(expr);
        Some(returned)
    }

    /// The value of a bare `return` in a function with named results.
    fn named_results_rval(&self, origin: OriginSpan) -> Option<Rval> {
        let mut results: Vec<Rval> = self
            .named_results
            .iter()
            .map(|&sym| {
                let lv = Lval::local(sym, None, origin);
                Rval::new(None, origin, RvalKind::Var(lv))
            })
            .collect();
        match results.len() {
            0 | 1 => results.pop(),
            _ => Some(Rval::new(None, origin, RvalKind::Container(results))),
        }
    }

    /// Emits active deferred calls in strict **LIFO** order prior to return or function exit.
    ///
    /// Conditional defers (registered inside a branch that merged without returning) are wrapped
    /// in a may-execute branch so both taken and untaken paths remain sound.
    fn emit_defer_cleanup(&mut self) {
        if self.defers.is_empty() || self.terminated {
            return;
        }
        let snapshot: Vec<DeferredCall> = self.defers.iter().rev().cloned().collect();
        for d in snapshot {
            if self.terminated {
                break;
            }
            if d.conditional {
                let run_bb = self.new_block();
                let next_bb = self.new_block();
                let cond = Rval::new(None, d.origin, RvalKind::Literal);
                self.terminate_branch(cond, run_bb, next_bb);
                self.switch_to(run_bb);
                self.emit(
                    d.origin_ast,
                    d.origin,
                    true,
                    false,
                    IlInstrKind::Call(Box::new(CallInstr {
                        dst: None,
                        callee: d.callee,
                        receiver: d.receiver,
                        args: d.args,
                        kwargs: Vec::new(),
                    })),
                );
                self.terminate_goto(next_bb, EdgeKind::Normal);
                self.switch_to(next_bb);
            } else {
                self.emit(
                    d.origin_ast,
                    d.origin,
                    true,
                    false,
                    IlInstrKind::Call(Box::new(CallInstr {
                        dst: None,
                        callee: d.callee,
                        receiver: d.receiver,
                        args: d.args,
                        kwargs: Vec::new(),
                    })),
                );
            }
        }
    }

    fn lower_block(&mut self, block_id: AstNodeId) {
        let scope = self.resolver.push_scope(
            Some(self.resolver.current_scope()),
            false,
            Some(self.callable),
        );
        let _ = scope;
        let stmts = self.ast.child_ids(block_id).to_vec();
        self.lower_stmts(&stmts);
        self.resolver.pop_scope();
    }

    fn lower_stmts(&mut self, stmts: &[AstNodeId]) {
        for &stmt in stmts {
            if self.terminated {
                // Allow a later `label:` statement to re-open control flow (e.g., `goto target`).
                if self.ast.node(stmt).kind != AstNodeKind::LabeledStmt {
                    continue;
                }
            }
            self.lower_stmt(stmt, None);
        }
    }

    fn lower_stmt(&mut self, id: AstNodeId, label: Option<String>) {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);
        match node.kind {
            AstNodeKind::Block => self.lower_block(id),
            AstNodeKind::Declaration => {
                // Lower initialized var/const specs nested inside var_declaration/const_declaration.
                let kids = self.ast.child_ids(id).to_vec();
                for k in kids {
                    match self.ast.node(k).kind {
                        AstNodeKind::Assign => self.lower_assign(k),
                        AstNodeKind::Declaration => {
                            // Uninitialized `var x T` — define local in current scope.
                            let spec_kids = self.ast.child_ids(k).to_vec();
                            if spec_kids.len() >= 2 {
                                let scope = self.resolver.current_scope();
                                for &name_node in &spec_kids[..spec_kids.len() - 1] {
                                    if self.ast.node(name_node).kind == AstNodeKind::Identifier
                                        && self.ast.node_text(name_node) != "_"
                                    {
                                        self.resolver.define_local(scope, name_node, false);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            AstNodeKind::Assign => self.lower_assign(id),
            AstNodeKind::AugAssign => self.lower_aug_assign(id),
            AstNodeKind::ExprStmt => {
                let kids = self.ast.child_ids(id).to_vec();
                for k in kids {
                    let _ = self.lower_expr(k, true);
                }
            }
            AstNodeKind::Return => {
                let kids = self.ast.child_ids(id).to_vec();
                // Per Go spec: return expressions execute BEFORE deferred calls!
                let ret_val = if let Some(&expr) = kids.first()
                    && !self.defers.is_empty()
                    && !self.named_results.is_empty()
                {
                    // A deferred call sees the results as variables, and may still change them.
                    self.assign_named_results(expr)
                } else if let Some(&expr) = kids.first() {
                    let rv = self.lower_expr(expr, false);
                    let tmp = self.fresh_temp();
                    let dst = Lval::temp(tmp, rv.origin_ast, rv.origin);
                    self.emit(
                        rv.origin_ast,
                        rv.origin,
                        false,
                        true,
                        IlInstrKind::Assign {
                            dst: dst.clone(),
                            src: rv,
                        },
                    );
                    Some(Rval::new(dst.origin_ast, dst.origin, RvalKind::Var(dst)))
                } else {
                    self.named_results_rval(origin)
                };
                self.emit_defer_cleanup();
                self.terminate_return(ret_val);
            }
            AstNodeKind::Defer => self.lower_defer(id),
            AstNodeKind::If => self.lower_if(id),
            AstNodeKind::Switch => self.lower_switch(id, label),
            AstNodeKind::Loop => self.lower_for(id, label),
            AstNodeKind::LabeledStmt => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.is_empty() {
                    return;
                }
                let lbl = if self.ast.node(kids[0]).kind == AstNodeKind::Identifier {
                    Some(self.ast.node_text(kids[0]).to_string())
                } else {
                    None
                };
                let target_stmt = kids.get(1).copied();
                if let Some(name) = &lbl {
                    let lbl_bb = self.label_block(name);
                    if !self.terminated {
                        self.terminate_goto(lbl_bb, EdgeKind::Normal);
                    }
                    self.switch_to(lbl_bb);
                }
                if let Some(inner) = target_stmt {
                    self.lower_stmt(inner, lbl);
                }
            }
            AstNodeKind::ControlJump => self.lower_control_jump(id),
            AstNodeKind::Opaque(code) => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut inputs = Vec::new();
                for k in kids {
                    inputs.push(self.lower_expr(k, true));
                }
                self.emit(
                    Some(id),
                    origin,
                    true,
                    false,
                    IlInstrKind::Opaque {
                        code,
                        inputs,
                        dst: None,
                    },
                );
            }
            _ => {
                let _ = self.lower_expr(id, true);
            }
        }
    }

    fn lower_assign(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let op = self.ast.op_text(id);
        let is_short_decl = op == ":=" || self.ast.node(id).detail == AstNodeDetail::VarDecl;
        let lhs = kids[0];
        let rhs = kids[1];
        let origin = self.ast.origin_span(id);

        let lhs_items = if self.ast.node(lhs).kind == AstNodeKind::Container
            && self.ast.node(lhs).detail == AstNodeDetail::Container(ContainerKind::Tuple)
        {
            self.ast.child_ids(lhs).to_vec()
        } else {
            vec![lhs]
        };
        let rhs_items = if self.ast.node(rhs).kind == AstNodeKind::Container
            && self.ast.node(rhs).detail == AstNodeDetail::Container(ContainerKind::Tuple)
        {
            self.ast.child_ids(rhs).to_vec()
        } else {
            vec![rhs]
        };

        // Case 1: Single multi-return expression assigned to multiple LHS targets (e.g., `a, err := f()`).
        if rhs_items.len() == 1 && lhs_items.len() > 1 {
            let rv = self.lower_expr(rhs_items[0], false);
            let tmp = self.fresh_temp();
            let tmp_lval = Lval::temp(tmp, Some(rhs_items[0]), self.ast.origin_span(rhs_items[0]));
            self.emit(
                Some(id),
                origin,
                false,
                true,
                IlInstrKind::Assign {
                    dst: tmp_lval.clone(),
                    src: rv,
                },
            );
            let src_rval = Rval::new(
                tmp_lval.origin_ast,
                tmp_lval.origin,
                RvalKind::Var(tmp_lval),
            );
            for target in lhs_items {
                if self.ast.node(target).kind == AstNodeKind::Identifier
                    && self.ast.node_text(target) == "_"
                {
                    continue;
                }
                if let Some(dst) = self.lower_lval(target, is_short_decl) {
                    self.update_ptr_alias(&dst, None);
                    self.emit(
                        Some(id),
                        origin,
                        true,
                        false,
                        IlInstrKind::Assign {
                            dst,
                            src: src_rval.clone(),
                        },
                    );
                }
            }
            return;
        }

        // Case 2: Parallel assignment `a, b := e1, e2` or single `a := e1`.
        // Eagerly evaluate all RHS expressions into temps before writing any LHS (handles `a, b = b, a`).
        let pair_count = lhs_items.len().min(rhs_items.len());
        let mut staged: Vec<(Rval, Option<SymbolId>)> = Vec::with_capacity(pair_count);
        for &r_node in &rhs_items {
            let addr_target = self.extract_addr_of_local(r_node);
            let rv = self.lower_expr(r_node, false);
            if pair_count > 1 {
                let tmp = self.fresh_temp();
                let tmp_lval = Lval::temp(tmp, rv.origin_ast, rv.origin);
                self.emit(
                    rv.origin_ast,
                    rv.origin,
                    false,
                    true,
                    IlInstrKind::Assign {
                        dst: tmp_lval.clone(),
                        src: rv,
                    },
                );
                staged.push((
                    Rval::new(
                        tmp_lval.origin_ast,
                        tmp_lval.origin,
                        RvalKind::Var(tmp_lval),
                    ),
                    addr_target,
                ));
            } else {
                staged.push((rv, addr_target));
            }
        }

        for (target, (src, addr_target)) in lhs_items.into_iter().zip(staged) {
            if self.ast.node(target).kind == AstNodeKind::Identifier
                && self.ast.node_text(target) == "_"
            {
                continue;
            }
            let Some(src) = self.lower_deref_write(id, target, src) else {
                continue;
            };
            if let Some(dst) = self.lower_lval(target, is_short_decl) {
                self.update_ptr_alias(&dst, addr_target);
                self.emit(
                    Some(id),
                    origin,
                    true,
                    false,
                    IlInstrKind::Assign { dst, src },
                );
            }
        }
    }

    /// Lowers the pointer dereference write `*p = src` in the statement `id`: updates both the
    /// aliased local (if unambiguous in this straight-line block) and `p` itself. Gives `src` back
    /// if `target` is something else.
    fn lower_deref_write(&mut self, id: AstNodeId, target: AstNodeId, src: Rval) -> Option<Rval> {
        let origin = self.ast.origin_span(id);
        if self.ast.node(target).kind == AstNodeKind::UnaryOp
            && self.ast.op_text(target) == "*"
            && let Some(&inner) = self.ast.child_ids(target).first()
            && let Some(ptr_lval) = self.lower_lval(inner, false)
        {
            if ptr_lval.offsets.is_empty()
                && let VarBase::Local(ptr_sym) = ptr_lval.base
                && let Some(&pointee) = self.ptr_aliases.get(&ptr_sym)
            {
                let pointee_lval = Lval::local(pointee, Some(target), self.ast.origin_span(target));
                self.emit(
                    Some(id),
                    origin,
                    true,
                    false,
                    IlInstrKind::Assign {
                        dst: pointee_lval,
                        src: src.clone(),
                    },
                );
            } else {
                self.written_through
                    .extend(crate::chain::written_through(self.ast, target, &ptr_lval));
            }
            self.emit(
                Some(id),
                origin,
                true,
                false,
                IlInstrKind::Assign { dst: ptr_lval, src },
            );
            return None;
        }
        Some(src)
    }

    fn extract_addr_of_local(&self, node: AstNodeId) -> Option<SymbolId> {
        if self.ast.node(node).kind == AstNodeKind::UnaryOp
            && self.ast.op_text(node) == "&"
            && let Some(&inner) = self.ast.child_ids(node).first()
            && self.ast.node(inner).kind == AstNodeKind::Identifier
        {
            return self.resolver.lookup(inner).map(|(s, _)| s);
        }
        None
    }

    fn update_ptr_alias(&mut self, dst: &Lval, addr_target: Option<SymbolId>) {
        if !dst.offsets.is_empty() {
            return;
        }
        if let VarBase::Local(sym) = dst.base {
            if let Some(target) = addr_target {
                self.ptr_aliases.insert(sym, target);
            } else {
                self.ptr_aliases.remove(&sym);
            }
        }
    }

    fn lower_aug_assign(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        let origin = self.ast.origin_span(id);
        let op = self.ast.op_text(id);
        if op == "++" || op == "--" {
            if let Some(&target) = kids.first() {
                let _ = self.lower_expr(target, false);
            }
            return;
        }
        // Both sides are parsed as lists, which have one item here.
        let item = |&list: &AstNodeId| match self.ast.child_ids(list) {
            &[only] if self.ast.node(list).kind == AstNodeKind::Container => only,
            _ => list,
        };
        let &[target, value, ..] = &kids.iter().map(item).collect::<Vec<_>>()[..] else {
            return;
        };
        let lhs_rv = self.lower_expr(target, false);
        let rhs_rv = self.lower_expr(value, false);
        let operands = RvalKind::Binary(Box::new(lhs_rv), Box::new(rhs_rv));
        let combined = Rval::new(Some(id), origin, operands);
        let Some(combined) = self.lower_deref_write(id, target, combined) else {
            return;
        };
        if let Some(dst) = self.lower_lval(target, false) {
            self.emit(
                Some(id),
                origin,
                true,
                false,
                IlInstrKind::Assign { dst, src: combined },
            );
        }
    }

    fn lower_defer(&mut self, id: AstNodeId) {
        let Some(&call_id) = self.ast.child_ids(id).first() else {
            return;
        };
        let call_node = self.ast.node(call_id);
        let call_origin = self.ast.origin_span(call_id);
        if !matches!(
            call_node.kind,
            AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast
        ) {
            let _ = self.lower_expr(call_id, true);
            return;
        }

        let kids = self.ast.child_ids(call_id).to_vec();
        if kids.is_empty() {
            return;
        }
        let (callee, receiver) = self.lower_callee(&kids);

        // Eagerly evaluate receiver (if any) and every argument RIGHT HERE at the `defer` site,
        // keeping the original expression's `origin_ast` / `origin` on the temp `Rval` so
        // `focus-metavariable` still resolves inside the deferred cleanup call!
        let captured_recv = receiver.map(|rv| self.capture_defer_arg(rv));
        let mut captured_args = Vec::with_capacity(kids.len() - 1);
        for &arg_node in &kids[1..] {
            if self.is_type_args(arg_node) {
                // Skip generic type argument list `[T]`.
                continue;
            }
            let rv = self.lower_expr(arg_node, false);
            captured_args.push(self.capture_defer_arg(rv));
        }
        let captured_callee = match callee {
            CallTarget::Dynamic(rv) => CallTarget::Dynamic(Box::new(self.capture_defer_arg(*rv))),
            direct => direct,
        };

        self.defers.push(DeferredCall {
            origin_ast: Some(call_id),
            origin: call_origin,
            callee: captured_callee,
            receiver: captured_recv,
            args: captured_args,
            conditional: false,
        });
    }

    fn capture_defer_arg(&mut self, rv: Rval) -> Rval {
        let orig_ast = rv.origin_ast;
        let orig_span = rv.origin;
        let tmp = self.fresh_temp();
        let tmp_lval = Lval::temp(tmp, orig_ast, orig_span);
        self.emit(
            orig_ast,
            orig_span,
            false,
            true,
            IlInstrKind::Assign {
                dst: tmp_lval.clone(),
                src: rv,
            },
        );
        Rval::new(orig_ast, orig_span, RvalKind::Var(tmp_lval))
    }

    fn lower_if(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        // `if [init] cond { then } [else (block | if)]`
        let Some(first_block_pos) = kids
            .iter()
            .position(|&k| self.ast.node(k).kind == AstNodeKind::Block)
        else {
            return;
        };

        // Go `if` init statement introduces a block scope spanning cond, then, and else.
        let has_init = first_block_pos >= 2;
        if has_init {
            let scope = self.resolver.current_scope();
            self.resolver
                .push_scope(Some(scope), false, Some(self.callable));
            self.lower_stmt(kids[0], None);
        }

        let cond_node = if has_init { kids[1] } else { kids[0] };
        let cond_rv = self.lower_expr(cond_node, false);

        let then_bb = self.new_block();
        let else_bb = self.new_block();
        let merge_bb = self.new_block();
        let has_else = first_block_pos + 1 < kids.len();

        self.terminate_branch(cond_rv, then_bb, if has_else { else_bb } else { merge_bb });

        let base_defers_len = self.defers.len();

        // Lower `then` branch.
        self.switch_to(then_bb);
        self.lower_block(kids[first_block_pos]);
        let then_exited_via_return = self.terminated && self.exited_via_return;
        let then_falls_through = !self.terminated;
        if then_falls_through {
            self.terminate_goto(merge_bb, EdgeKind::Normal);
        }
        let then_added_defers: Vec<DeferredCall> = self.defers.drain(base_defers_len..).collect();

        // Lower `else` / `else if` branch.
        let mut else_added_defers = Vec::new();
        let mut else_exited_via_return = false;
        let mut else_falls_through = !has_else;
        if has_else {
            self.switch_to(else_bb);
            let alt = kids[first_block_pos + 1];
            match self.ast.node(alt).kind {
                AstNodeKind::Block => self.lower_block(alt),
                AstNodeKind::If => self.lower_if(alt),
                _ => self.lower_stmt(alt, None),
            }
            else_exited_via_return = self.terminated && self.exited_via_return;
            else_falls_through = !self.terminated;
            if else_falls_through {
                self.terminate_goto(merge_bb, EdgeKind::Normal);
            }
            else_added_defers = self.defers.drain(base_defers_len..).collect();
        }

        // Preserve defers from any branch that did NOT exit via `return` (including branches
        // ending in `break`, `continue`, or `goto` — those do NOT run defers yet in Go!).
        if !then_exited_via_return {
            for mut d in then_added_defers {
                d.conditional = true;
                self.defers.push(d);
            }
        }
        if has_else && !else_exited_via_return {
            for mut d in else_added_defers {
                d.conditional = true;
                self.defers.push(d);
            }
        }

        if has_init {
            self.resolver.pop_scope();
        }

        if then_falls_through || else_falls_through {
            self.switch_to(merge_bb);
        } else {
            self.terminated = true;
        }
    }

    /// Lowers Go `expression_switch_statement` and `type_switch_statement`.
    ///
    /// Enforces **no implicit fallthrough**: each case exits directly to `merge_bb`
    /// unless it executes an explicit `fallthrough` statement, which transfers control
    /// directly to the immediately following case body!
    fn lower_switch(&mut self, id: AstNodeId, label: Option<String>) {
        let kids = self.ast.child_ids(id).to_vec();
        let parent_scope = self.resolver.current_scope();
        self.resolver
            .push_scope(Some(parent_scope), false, Some(self.callable));

        let mut header_nodes = Vec::new();
        let mut cases = Vec::new();
        for k in kids {
            if self.ast.node(k).kind == AstNodeKind::Case {
                cases.push(k);
            } else {
                header_nodes.push(k);
            }
        }

        // Execute switch initializer(s) and switch tag/value expression.
        for h in header_nodes {
            match self.ast.node(h).kind {
                AstNodeKind::Assign => self.lower_assign(h),
                AstNodeKind::AugAssign => self.lower_aug_assign(h),
                AstNodeKind::ExprStmt => self.lower_stmt(h, None),
                _ => {
                    let _ = self.lower_expr(h, true);
                }
            }
        }

        let merge_bb = self.new_block();
        self.break_targets.push(BreakTarget {
            label,
            break_bb: merge_bb,
            continue_bb: None,
        });

        let body_bbs: Vec<BasicBlockId> = cases.iter().map(|_| self.new_block()).collect();
        let default_idx = cases
            .iter()
            .position(|&c| self.ast.node(c).detail == AstNodeDetail::Clause(ClauseKind::Default));

        // Build case dispatch chain (checking non-default case expressions top-to-bottom).
        for (idx, &case_id) in cases.iter().enumerate() {
            if Some(idx) == default_idx {
                continue;
            }
            let ckids = self.ast.child_ids(case_id);
            let test_exprs = split_case_header_and_stmts(self.ast, ckids).0;
            let mut cond_rv = Rval::new(None, self.ast.origin_span(case_id), RvalKind::Literal);
            for &expr in test_exprs {
                cond_rv = self.lower_expr(expr, false);
            }
            let next_check_bb = self.new_block();
            self.terminate_branch(cond_rv, body_bbs[idx], next_check_bb);
            self.switch_to(next_check_bb);
        }

        if let Some(def_i) = default_idx {
            self.terminate_goto(body_bbs[def_i], EdgeKind::Normal);
        } else {
            self.terminate_goto(merge_bb, EdgeKind::Normal);
        }

        let base_defers_len = self.defers.len();
        let mut reachable_defers = Vec::new();
        let mut any_reaches_merge = default_idx.is_none();

        // Lower each case body with NO implicit fallthrough (explicit `fallthrough` only).
        for (idx, &case_id) in cases.iter().enumerate() {
            self.switch_to(body_bbs[idx]);
            let ckids = self.ast.child_ids(case_id).to_vec();
            let (_, body_stmts) = split_case_header_and_stmts(self.ast, &ckids);
            let body_stmts = body_stmts.to_vec();
            let case_scope = self.resolver.current_scope();
            self.resolver
                .push_scope(Some(case_scope), false, Some(self.callable));

            let mut explicit_fallthrough = false;
            for &stmt in &body_stmts {
                if self.terminated && self.ast.node(stmt).kind != AstNodeKind::LabeledStmt {
                    continue;
                }
                if self.ast.node(stmt).kind == AstNodeKind::ControlJump
                    && self.ast.node(stmt).detail == AstNodeDetail::Jump(JumpKind::Fallthrough)
                {
                    explicit_fallthrough = true;
                    if let Some(&next_body) = body_bbs.get(idx + 1) {
                        self.terminate_goto(next_body, EdgeKind::Normal);
                    } else {
                        self.terminate_goto(merge_bb, EdgeKind::Normal);
                    }
                } else {
                    self.lower_stmt(stmt, None);
                }
            }
            self.resolver.pop_scope();

            let case_exited_via_return = self.terminated && self.exited_via_return;
            let case_added: Vec<DeferredCall> = self.defers.drain(base_defers_len..).collect();
            if !self.terminated && !explicit_fallthrough {
                any_reaches_merge = true;
                self.terminate_goto(merge_bb, EdgeKind::Normal);
            }
            // Defers registered before `break`, `continue`, `goto`, or `fallthrough` have NOT
            // executed yet — preserve them as conditional for subsequent returns / function exit.
            if !case_exited_via_return {
                for mut d in case_added {
                    d.conditional = true;
                    reachable_defers.push(d);
                }
            }
        }

        self.defers.extend(reachable_defers);
        self.break_targets.pop();
        self.resolver.pop_scope();

        // Check if any `break` jumped into `merge_bb`.
        let has_pred = self.edges.iter().any(|&(_, to, _)| to == merge_bb);
        if any_reaches_merge || has_pred {
            self.switch_to(merge_bb);
        } else {
            self.terminated = true;
        }
    }

    /// Lowers Go `for` loops: classic 3-clause, condition-only, infinite, and `range`.
    fn lower_for(&mut self, id: AstNodeId, label: Option<String>) {
        let kids = self.ast.child_ids(id).to_vec();
        let Some(body_pos) = kids
            .iter()
            .position(|&k| self.ast.node(k).kind == AstNodeKind::Block)
        else {
            return;
        };
        let body_id = kids[body_pos];
        let parent_scope = self.resolver.current_scope();
        self.resolver
            .push_scope(Some(parent_scope), false, Some(self.callable));

        let header_bb = self.new_block();
        let body_bb = self.new_block();
        let update_bb = self.new_block();
        let exit_bb = self.new_block();

        let mut update_node: Option<AstNodeId> = None;
        let mut cond_node: Option<AstNodeId> = None;
        let mut range_info: Option<(Vec<AstNodeId>, Rval, bool)> = None;

        if body_pos >= 1 {
            let clause_id = kids[0];
            let clause_node = self.ast.node(clause_id);
            if clause_node.detail == AstNodeDetail::Container(ContainerKind::Other)
                && clause_node.kind == AstNodeKind::Container
            {
                // 3-slot `for_clause`: `[init, cond, update]` (`JumpKind::Pass` if omitted).
                let ckids = self.ast.child_ids(clause_id).to_vec();
                if let Some(&init) = ckids.first()
                    && !is_pass(self.ast, init)
                {
                    self.lower_stmt(init, None);
                }
                if let Some(&cond) = ckids.get(1)
                    && !is_pass(self.ast, cond)
                {
                    cond_node = Some(cond);
                }
                if let Some(&upd) = ckids.get(2)
                    && !is_pass(self.ast, upd)
                {
                    update_node = Some(upd);
                }
            } else if clause_node.detail == AstNodeDetail::Clause(ClauseKind::Range) {
                // `range_clause`: `[optional left, right]` (evaluated once before the loop!).
                let rkids = self.ast.child_ids(clause_id).to_vec();
                let is_short_decl = self.ast.op_text(clause_id) == ":=";
                if rkids.len() >= 2 {
                    let lhs = rkids[0];
                    let rhs = rkids[1];
                    let src_rv = self.lower_expr(rhs, false);
                    let tmp = self.fresh_temp();
                    let tmp_lval = Lval::temp(tmp, src_rv.origin_ast, src_rv.origin);
                    self.emit(
                        Some(rhs),
                        self.ast.origin_span(rhs),
                        false,
                        true,
                        IlInstrKind::Assign {
                            dst: tmp_lval.clone(),
                            src: src_rv,
                        },
                    );
                    let mut elem_lval = tmp_lval;
                    elem_lval.offsets.push(LvalOffset::DynamicIndex);
                    let elem_rv = Rval::new(
                        Some(rhs),
                        self.ast.origin_span(rhs),
                        RvalKind::Var(elem_lval),
                    );
                    let lhs_items = if self.ast.node(lhs).kind == AstNodeKind::Container {
                        self.ast.child_ids(lhs).to_vec()
                    } else {
                        vec![lhs]
                    };
                    range_info = Some((lhs_items, elem_rv, is_short_decl));
                } else if let Some(&rhs) = rkids.first() {
                    let _ = self.lower_expr(rhs, true);
                }
            } else {
                // Condition-only `for cond { ... }`.
                cond_node = Some(clause_id);
            }
        }

        self.terminate_goto(header_bb, EdgeKind::Normal);
        self.switch_to(header_bb);

        if let Some(cn) = cond_node {
            let cond_rv = self.lower_expr(cn, false);
            self.terminate_branch(cond_rv, body_bb, exit_bb);
        } else if range_info.is_some() {
            let cond_rv = Rval::new(None, self.ast.origin_span(id), RvalKind::Literal);
            self.terminate_branch(cond_rv, body_bb, exit_bb);
        } else {
            // Infinite `for { ... }` loop.
            self.terminate_goto(body_bb, EdgeKind::Normal);
        }

        self.break_targets.push(BreakTarget {
            label,
            break_bb: exit_bb,
            continue_bb: Some(update_bb),
        });

        let base_defers_len = self.defers.len();
        self.switch_to(body_bb);

        if let Some((lhs_items, elem_rv, is_short_decl)) = range_info {
            for target in lhs_items {
                if self.ast.node(target).kind == AstNodeKind::Identifier
                    && self.ast.node_text(target) == "_"
                {
                    continue;
                }
                if let Some(dst) = self.lower_lval(target, is_short_decl) {
                    self.emit(
                        Some(id),
                        self.ast.origin_span(target),
                        true,
                        false,
                        IlInstrKind::Assign {
                            dst,
                            src: elem_rv.clone(),
                        },
                    );
                }
            }
        }

        self.lower_block(body_id);
        let body_added_defers: Vec<DeferredCall> = self.defers.drain(base_defers_len..).collect();
        for mut d in body_added_defers {
            d.conditional = true;
            self.defers.push(d);
        }
        if !self.terminated {
            self.terminate_goto(update_bb, EdgeKind::Normal);
        }

        self.switch_to(update_bb);
        if let Some(upd) = update_node {
            self.lower_stmt(upd, None);
        }
        if !self.terminated {
            self.terminate_goto(header_bb, EdgeKind::BackEdge);
        }

        self.break_targets.pop();
        self.resolver.pop_scope();

        let has_exit_pred = self.edges.iter().any(|&(_, to, _)| to == exit_bb);
        if has_exit_pred {
            self.switch_to(exit_bb);
        } else {
            self.terminated = true;
        }
    }

    fn lower_control_jump(&mut self, id: AstNodeId) {
        let jump_kind = match self.ast.node(id).detail {
            AstNodeDetail::Jump(k) => k,
            _ => return,
        };
        let label_name = self
            .ast
            .child_ids(id)
            .first()
            .filter(|&&c| self.ast.node(c).kind == AstNodeKind::Identifier)
            .map(|&c| self.ast.node_text(c));

        match jump_kind {
            JumpKind::Break => {
                let target = if let Some(lbl) = label_name {
                    self.break_targets
                        .iter()
                        .rev()
                        .find(|t| t.label.as_deref() == Some(lbl))
                        .map(|t| t.break_bb)
                } else {
                    self.break_targets.last().map(|t| t.break_bb)
                };
                if let Some(bb) = target {
                    self.terminate_goto(bb, EdgeKind::Normal);
                }
            }
            JumpKind::Continue => {
                let target = if let Some(lbl) = label_name {
                    self.break_targets
                        .iter()
                        .rev()
                        .find(|t| t.label.as_deref() == Some(lbl))
                        .and_then(|t| t.continue_bb)
                } else {
                    self.break_targets.iter().rev().find_map(|t| t.continue_bb)
                };
                if let Some(bb) = target {
                    self.terminate_goto(bb, EdgeKind::BackEdge);
                }
            }
            JumpKind::Goto => {
                if let Some(lbl) = label_name {
                    let bb = self.label_block(lbl);
                    self.terminate_goto(bb, EdgeKind::Normal);
                }
            }
            _ => {}
        }
    }

    fn lower_lval(&mut self, id: AstNodeId, is_short_decl: bool) -> Option<Lval> {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);
        match node.kind {
            AstNodeKind::Identifier => {
                if self.ast.node_text(id) == "_" {
                    return None;
                }
                let (sym, is_global) = if is_short_decl {
                    let scope = self.resolver.current_scope();
                    let sym = self.resolver.define_local(scope, id, false);
                    let is_global = scope == self.resolver.pkg_scope;
                    (sym, is_global)
                } else {
                    self.resolver.resolve_or_define_in_current(id)?
                };
                Some(if is_global {
                    Lval::global(sym, Some(id), origin)
                } else {
                    Lval::local(sym, Some(id), origin)
                })
            }
            AstNodeKind::Attribute => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() < 2 {
                    return None;
                }
                let mut base = self.lower_lval(kids[0], false)?;
                let field_name = self.ast.node_text(kids[1]).to_string();
                base.offsets.push(LvalOffset::Field(field_name));
                base.origin_ast = Some(id);
                base.origin = origin;
                Some(base)
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() < 2 {
                    return None;
                }
                let mut base = self.lower_lval(kids[0], false)?;
                let _ = self.lower_expr(kids[1], false);
                base.offsets.push(LvalOffset::DynamicIndex);
                base.origin_ast = Some(id);
                base.origin = origin;
                Some(base)
            }
            // `(*p).f` is `p.f`.
            AstNodeKind::UnaryOp if self.ast.op_text(id) == "*" => {
                self.lower_lval(*self.ast.child_ids(id).first()?, false)
            }
            _ => None,
        }
    }

    /// Lowers what the predeclared `copy(dst, src)` does: it writes elements of `dst` and keeps
    /// the others.
    fn lower_builtin_copy(&mut self, call: AstNodeId, src: Option<Rval>) {
        let &[callee, dst, _] = self.ast.child_ids(call) else {
            return;
        };
        if self.ast.node(callee).kind != AstNodeKind::Identifier
            || self.ast.node_text(callee) != "copy"
            || self.resolver.lookup(callee).is_some()
        {
            return;
        }
        // `b[2:]` shares its elements with `b`.
        let mut whole = dst;
        while self.ast.node(whole).kind == AstNodeKind::Slice
            && let Some(&operand) = self.ast.child_ids(whole).first()
        {
            whole = operand;
        }
        if let Some(src) = src
            && let Some(mut element) = self.lower_lval(whole, false)
        {
            element.offsets.push(LvalOffset::DynamicIndex);
            let assign = IlInstrKind::Assign { dst: element, src };
            self.emit(None, self.ast.origin_span(call), false, true, assign);
        }
    }

    /// Whether `node` is the `[T]` of a generic function, or the `[i]` of an element.
    fn is_type_args(&self, node: AstNodeId) -> bool {
        self.ast.node(node).detail == AstNodeDetail::Container(ContainerKind::Other)
    }

    /// Lowers what is called by a call with children `kids`.
    fn lower_callee(&mut self, kids: &[AstNodeId]) -> (CallTarget, Option<Rval>) {
        let fn_node = kids[0];
        let node = self.ast.node(fn_node);
        let origin = self.ast.origin_span(fn_node);
        match node.kind {
            AstNodeKind::Identifier => {
                let var = self.resolver.resolve_read(fn_node);
                if let Some((symbol, false)) = var
                    && kids.get(1).is_some_and(|&node| self.is_type_args(node))
                {
                    // `m[i]()` parses as a call of a generic function, which no variable is.
                    let mut element = Lval::local(symbol, Some(fn_node), origin);
                    element.offsets.push(LvalOffset::DynamicIndex);
                    let element = Rval::new(Some(fn_node), origin, RvalKind::Var(element));
                    return (CallTarget::Dynamic(Box::new(element)), None);
                }
                let callee = CallTarget::Direct {
                    name: self.ast.node_text(fn_node).to_string(),
                    origin_ast: Some(fn_node),
                    origin,
                };
                (callee, None)
            }
            AstNodeKind::Attribute => {
                let kids = self.ast.child_ids(fn_node).to_vec();
                if kids.len() >= 2 {
                    let obj = kids[0];
                    let field = kids[1];
                    // Only attach a receiver when the base operand is a local/value expression
                    // (e.g., `req.URL.Query().Get("cmd")`), not a bare package identifier like `exec`
                    // (which would harmlessly evaluate to Literal anyway).
                    let mut package = None;
                    let recv = match self.ast.node(obj).kind {
                        AstNodeKind::Identifier => {
                            if self.resolver.lookup(obj).is_some() {
                                Some(self.lower_expr(obj, false))
                            } else {
                                package = self.resolver.imports.get(self.ast.node_text(obj));
                                None
                            }
                        }
                        _ => Some(self.lower_expr(obj, false)),
                    };
                    let name = match package {
                        Some(path) => format!("\"{path}\".{}", self.ast.node_text(field)),
                        None => spelled_callee(self.ast, fn_node),
                    };
                    (
                        CallTarget::Direct {
                            name,
                            origin_ast: Some(fn_node),
                            origin,
                        },
                        recv,
                    )
                } else {
                    (
                        CallTarget::Dynamic(Box::new(self.lower_expr(fn_node, false))),
                        None,
                    )
                }
            }
            _ => (
                CallTarget::Dynamic(Box::new(self.lower_expr(fn_node, false))),
                None,
            ),
        }
    }

    fn lower_expr(&mut self, id: AstNodeId, as_stmt_step: bool) -> Rval {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);
        match node.kind {
            AstNodeKind::Literal => Rval::new(Some(id), origin, RvalKind::Literal),
            AstNodeKind::Identifier => {
                if let Some((sym, is_global)) = self.resolver.resolve_read(id) {
                    let lval = if is_global {
                        Lval::global(sym, Some(id), origin)
                    } else {
                        Lval::local(sym, Some(id), origin)
                    };
                    Rval::new(Some(id), origin, RvalKind::Var(lval))
                } else {
                    Rval::new(Some(id), origin, RvalKind::Literal)
                }
            }
            AstNodeKind::Attribute => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() < 2 {
                    return Rval::new(Some(id), origin, RvalKind::Literal);
                }
                let base_rv = self.lower_expr(kids[0], false);
                let field_name = self.ast.node_text(kids[1]).to_string();
                let mut base_lval = match base_rv.kind {
                    RvalKind::Var(lv) => lv,
                    // An unmodeled base such as `os` in `os.Args[1]`: keep the inner read
                    // so a source or sanitizer matching it still binds.
                    RvalKind::Literal => {
                        return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(base_rv)));
                    }
                    _ => {
                        let tmp = self.fresh_temp();
                        let lv = Lval::temp(tmp, base_rv.origin_ast, base_rv.origin);
                        self.emit(
                            base_rv.origin_ast,
                            base_rv.origin,
                            false,
                            true,
                            IlInstrKind::Assign {
                                dst: lv.clone(),
                                src: base_rv,
                            },
                        );
                        lv
                    }
                };
                base_lval.offsets.push(LvalOffset::Field(field_name));
                base_lval.origin_ast = Some(id);
                base_lval.origin = origin;
                Rval::new(Some(id), origin, RvalKind::Var(base_lval))
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() < 2 {
                    return Rval::new(Some(id), origin, RvalKind::Literal);
                }
                let base_rv = self.lower_expr(kids[0], false);
                let index = self.lower_expr(kids[1], false);
                let at = index.origin;
                if let Some(kind) = unfollowed_index(self.ast, Some(self.node), index) {
                    self.emit(None, at, false, true, kind);
                }
                let mut base_lval = match base_rv.kind {
                    RvalKind::Var(lv) => lv,
                    // An unmodeled base such as `os` in `os.Args[1]`: keep the inner read
                    // so a source or sanitizer matching it still binds.
                    RvalKind::Literal => {
                        return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(base_rv)));
                    }
                    _ => {
                        let tmp = self.fresh_temp();
                        let lv = Lval::temp(tmp, base_rv.origin_ast, base_rv.origin);
                        self.emit(
                            base_rv.origin_ast,
                            base_rv.origin,
                            false,
                            true,
                            IlInstrKind::Assign {
                                dst: lv.clone(),
                                src: base_rv,
                            },
                        );
                        lv
                    }
                };
                base_lval.offsets.push(LvalOffset::DynamicIndex);
                base_lval.origin_ast = Some(id);
                base_lval.origin = origin;
                Rval::new(Some(id), origin, RvalKind::Var(base_lval))
            }
            AstNodeKind::Slice => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut base = Rval::new(Some(id), origin, RvalKind::Literal);
                for (idx, k) in kids.into_iter().enumerate() {
                    let rv = self.lower_expr(k, false);
                    if idx == 0 {
                        base = rv;
                    }
                }
                base
            }
            AstNodeKind::UnaryOp => {
                let op = self.ast.op_text(id);
                let kids = self.ast.child_ids(id).to_vec();
                let Some(&operand) = kids.first() else {
                    return Rval::new(Some(id), origin, RvalKind::Literal);
                };
                // Dereference `*p`: if `p` is unambiguously aliased to local `x` in this block,
                // read `x` directly so `*p` reflects writes to `x` and vice versa!
                if op == "*"
                    && self.ast.node(operand).kind == AstNodeKind::Identifier
                    && let Some((ptr_sym, _)) = self.resolver.resolve_read(operand)
                    && let Some(&pointee) = self.ptr_aliases.get(&ptr_sym)
                {
                    let lv = Lval::local(pointee, Some(id), origin);
                    return Rval::new(Some(id), origin, RvalKind::Var(lv));
                }
                let inner = self.lower_expr(operand, false);
                Rval::new(Some(id), origin, RvalKind::Unary(Box::new(inner)))
            }
            AstNodeKind::BinaryOp | AstNodeKind::BoolOp | AstNodeKind::Compare => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut acc: Option<Rval> = None;
                for k in kids {
                    if self.ast.node(k).kind == AstNodeKind::Operator {
                        continue;
                    }
                    let rv = self.lower_expr(k, false);
                    acc = Some(match acc {
                        None => rv,
                        Some(prev) => Rval::new(
                            Some(id),
                            origin,
                            RvalKind::Binary(Box::new(prev), Box::new(rv)),
                        ),
                    });
                }
                acc.unwrap_or_else(|| Rval::new(Some(id), origin, RvalKind::Literal))
            }
            AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.is_empty() {
                    return Rval::new(Some(id), origin, RvalKind::Literal);
                }
                let (callee, receiver) = self.lower_callee(&kids);
                let mut args = Vec::with_capacity(kids.len() - 1);
                for &arg_node in &kids[1..] {
                    // Skip generic type argument list `[T]`.
                    if self.is_type_args(arg_node) {
                        continue;
                    }
                    args.push(self.lower_expr(arg_node, false));
                }
                let copied = args.get(1).cloned();
                let tmp = self.fresh_temp();
                let dst_lval = Lval::temp(tmp, Some(id), origin);
                self.emit(
                    Some(id),
                    origin,
                    as_stmt_step,
                    false,
                    IlInstrKind::Call(Box::new(CallInstr {
                        dst: Some(dst_lval.clone()),
                        callee,
                        receiver,
                        args,
                        kwargs: Vec::new(),
                    })),
                );
                self.lower_builtin_copy(id, copied);
                Rval::new(Some(id), origin, RvalKind::Var(dst_lval))
            }
            AstNodeKind::Container => {
                let detail = node.detail;
                let kids = self.ast.child_ids(id).to_vec();
                // Type assertion `x.(T)`: propagate taint from operand `x`.
                if detail == AstNodeDetail::Container(ContainerKind::TypeAssertion)
                    && let Some(&first) = kids.first()
                {
                    return self.lower_expr(first, false);
                }
                // Variadic arg `args...`: unwrap to inner operand preserving taint.
                if detail == AstNodeDetail::Container(ContainerKind::ListSplat)
                    && let Some(&first) = kids.first()
                {
                    return self.lower_expr(first, false);
                }
                let mut items = Vec::with_capacity(kids.len());
                for k in kids {
                    items.push(self.lower_expr(k, false));
                }
                Rval::new(Some(id), origin, RvalKind::Container(items))
            }
            AstNodeKind::Lambda => {
                self.nested_lambdas
                    .push((id, self.resolver.current_scope()));
                // `p := &x` is only followed up to here.
                if !self.ptr_aliases.is_empty() {
                    let names: FxHashSet<&str> = subtree(self.ast, id)
                        .into_iter()
                        .filter(|&node| self.ast.node(node).kind == AstNodeKind::Identifier)
                        .map(|node| self.ast.node_text(node))
                        .collect();
                    for (&pointer, &pointee) in &self.ptr_aliases {
                        if names.contains(self.resolver.symbols.symbol(pointer).name.as_str()) {
                            for var in [pointer, pointee] {
                                self.unfollowed.insert(VarBase::Local(var), origin.range);
                            }
                        }
                    }
                }
                let dst = Lval::temp(self.fresh_temp(), Some(id), origin);
                let kind = IlInstrKind::inner_function(dst.clone(), id, false);
                self.emit(Some(id), origin, false, true, kind);
                Rval::new(Some(id), origin, RvalKind::Var(dst))
            }
            AstNodeKind::Opaque(code) => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut inputs = Vec::with_capacity(kids.len());
                for k in kids {
                    inputs.push(self.lower_expr(k, true));
                }
                let tmp = self.fresh_temp();
                let dst_lval = Lval::temp(tmp, Some(id), origin);
                self.emit(
                    Some(id),
                    origin,
                    as_stmt_step,
                    false,
                    IlInstrKind::Opaque {
                        code,
                        inputs,
                        dst: Some(dst_lval.clone()),
                    },
                );
                Rval::new(Some(id), origin, RvalKind::Var(dst_lval))
            }
            _ => Rval::new(Some(id), origin, RvalKind::Literal),
        }
    }
}

fn is_pass(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).kind == AstNodeKind::ControlJump
        && ast.node(id).detail == AstNodeDetail::Jump(JumpKind::Pass)
}

/// Splits a Go `expression_case` / `type_case` / `default_case`'s children into
/// `(case_test_expressions, case_body_statements)`.
///
/// In `tree-sitter-go`, `expression_case` starts with an `expression_list` (lowered as
/// `Container(Tuple)`) followed by body statements. `type_case` starts with type nodes
/// followed by statements. `default_case` has only body statements.
fn split_case_header_and_stmts<'a>(
    ast: &NormalizedAst,
    kids: &'a [AstNodeId],
) -> (&'a [AstNodeId], &'a [AstNodeId]) {
    if kids.is_empty() {
        return (&[], &[]);
    }
    let first_kind = ast.node(kids[0]).kind;
    let first_detail = ast.node(kids[0]).detail;
    if first_kind == AstNodeKind::Container
        && first_detail == AstNodeDetail::Container(ContainerKind::Tuple)
    {
        (&kids[..1], &kids[1..])
    } else if first_kind == AstNodeKind::Identifier
        || (first_kind == AstNodeKind::Container
            && first_detail == AstNodeDetail::Container(ContainerKind::Other))
    {
        // Type case leading type expression(s).
        let split = kids
            .iter()
            .position(|&k| {
                !matches!(ast.node(k).kind, AstNodeKind::Identifier)
                    && !(ast.node(k).kind == AstNodeKind::Container
                        && ast.node(k).detail == AstNodeDetail::Container(ContainerKind::Other))
            })
            .unwrap_or(kids.len());
        (&kids[..split], &kids[split..])
    } else {
        (&[], kids)
    }
}
