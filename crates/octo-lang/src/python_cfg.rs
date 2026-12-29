//! Python `FileSymbols` side-table overlay and `NormalizedAst -> FunctionCfg` lowering
//! (Public IR Seam #2 per ADR 0004).

use crate::chain::{names_in, passes_one_value_at_most, subtree, unfollowed_index};
use crate::python_index::imported_names;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, BasicBlock, BasicBlockId, ByteSpan, CallInstr,
    CallTarget, CallableId, ClauseKind, ContainerKind, EdgeKind, FileCfgs, FileId, FileSymbols,
    FunctionCfg, IlInstr, IlInstrKind, IlNodeId, ImportedReceiver, IncompleteCode,
    IncompleteSiteKey, JumpKind, LoopKind, Lval, LvalOffset, Nesting, NormalizedAst, OriginSpan,
    Rval, RvalKind, ScopeId, ScopeInfo, SymbolId, SymbolInfo, TempId, Terminator,
    UNPACKED_ARGS_MARKER, VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;

struct LoweringCtx<'a> {
    ast: &'a NormalizedAst,
    file_id: FileId,
    next_callable: u32,
    incomplete: Vec<IncompleteSiteKey>,
    cfgs: Vec<FunctionCfg>,
}

/// Lowers a file's module top-level code and every `FunctionDef` (including methods
/// and nested/decorated functions) into immutable [`FileSymbols`] and [`FunctionCfg`]s.
pub fn lower_file_to_cfgs(ast: &NormalizedAst, file_id: FileId) -> FileCfgs {
    let mut resolver = SymbolResolver::new(ast);
    let mod_scope = resolver.push_scope(None, true, None);

    // Pre-collect top-level declarations in module scope.
    let root_children = ast.child_ids(ast.root);
    resolver.collect_scope_decls(mod_scope, root_children);

    let mut ctx = LoweringCtx {
        ast,
        file_id,
        next_callable: 0,
        incomplete: Vec::new(),
        cfgs: Vec::new(),
    };

    // 1. Lower module top-level statements into its own CFG.
    let mod_callable = CallableId(ctx.next_callable);
    ctx.next_callable += 1;
    resolver.symbols.scopes[mod_scope.0 as usize].callable = Some(mod_callable);
    let mod_cfg = {
        let mut builder = CfgBuilder::new(
            FnHeader {
                callable: mod_callable,
                name: None,
                origin: ast.origin_span(ast.root),
                origin_ast: Some(ast.root),
                params: Vec::new(),
                scope: mod_scope,
            },
            ast,
            file_id,
            &mut resolver,
            &mut ctx.incomplete,
        );
        builder.lower_block_stmts(root_children);
        builder.finish()
    };
    ctx.cfgs.push(mod_cfg);

    // 2. Recursively discover and lower all FunctionDef bodies (preserving enclosing lexical scopes).
    lower_nested_function_defs(&mut ctx, root_children, mod_scope, &mut resolver);

    crate::chain::record_cfg_facts(&mut ctx.cfgs, ast, &resolver.symbols);
    FileCfgs {
        symbols: resolver.symbols,
        cfgs: ctx.cfgs,
        incomplete: ctx.incomplete,
    }
}

fn lower_nested_function_defs<'a>(
    ctx: &mut LoweringCtx<'a>,
    stmts: &[AstNodeId],
    enclosing_scope: ScopeId,
    resolver: &mut SymbolResolver<'a>,
) {
    let ast = ctx.ast;
    for &id in stmts {
        let node = ast.node(id);
        match node.kind {
            AstNodeKind::FunctionDef => {
                let callable = CallableId(ctx.next_callable);
                ctx.next_callable += 1;
                let defaults = function_params(ast, id);
                let (cfg, fn_scope, body_stmts) = lower_function_def(
                    ctx.ast,
                    ctx.file_id,
                    callable,
                    id,
                    enclosing_scope,
                    resolver,
                    &mut ctx.incomplete,
                );
                ctx.cfgs.push(cfg);
                lower_nested_function_defs(ctx, defaults.as_slice(), enclosing_scope, resolver);
                lower_nested_function_defs(ctx, body_stmts, fn_scope, resolver);
            }
            AstNodeKind::Lambda => {
                let callable = CallableId(ctx.next_callable);
                ctx.next_callable += 1;
                // A comprehension around it has a scope of its own.
                let around = resolver.lambda_scopes.get(&id).copied();
                let around = around.unwrap_or(enclosing_scope);
                let defaults = function_params(ast, id).map_or(&[][..], |list| ast.child_ids(list));
                let (cfg, fn_scope, body) = lower_function_def(
                    ctx.ast,
                    ctx.file_id,
                    callable,
                    id,
                    around,
                    resolver,
                    &mut ctx.incomplete,
                );
                ctx.cfgs.push(cfg);
                lower_nested_function_defs(ctx, defaults, around, resolver);
                lower_nested_function_defs(ctx, body, fn_scope, resolver);
            }
            // The names a class defines are not visible to the functions in it.
            _ => {
                lower_nested_function_defs(ctx, ast.child_ids(id), enclosing_scope, resolver);
            }
        }
    }
}

fn find_last_block(ast: &NormalizedAst, id: AstNodeId) -> Option<AstNodeId> {
    ast.child_ids(id)
        .iter()
        .rev()
        .copied()
        .find(|&c| ast.node(c).kind == AstNodeKind::Block)
}

fn lower_function_def<'a>(
    ast: &'a NormalizedAst,
    file_id: FileId,
    callable: CallableId,
    fn_id: AstNodeId,
    parent_scope: ScopeId,
    resolver: &mut SymbolResolver<'a>,
    incomplete: &mut Vec<IncompleteSiteKey>,
) -> (FunctionCfg, ScopeId, &'a [AstNodeId]) {
    let fn_scope = resolver.push_scope(Some(parent_scope), false, Some(callable));
    let kids = ast.child_ids(fn_id);
    let mut name = None;
    let mut params_node = None;
    let mut body_node = None;

    for &kid in kids {
        match ast.node(kid).kind {
            AstNodeKind::Identifier if name.is_none() => {
                name = Some(ast.node_text(kid).to_string());
            }
            AstNodeKind::Parameters => params_node = Some(kid),
            AstNodeKind::Block => body_node = Some(kid),
            _ => {}
        }
    }
    let is_lambda = ast.node(fn_id).kind == AstNodeKind::Lambda;
    if is_lambda {
        name = None;
        params_node = function_params(ast, fn_id);
    }

    let mut param_syms = Vec::new();
    if let Some(pnode) = params_node {
        collect_param_symbols(ast, pnode, fn_scope, resolver, &mut param_syms);
    }
    resolver
        .symbols
        .callable_params
        .insert(callable, param_syms.clone());

    let body_stmts = match body_node {
        // The body of a lambda is one expression, its last child.
        _ if is_lambda => &kids[kids.len().saturating_sub(1)..],
        Some(body) => ast.child_ids(body),
        None => &[],
    };
    resolver.collect_scope_decls(fn_scope, body_stmts);

    let mut builder = CfgBuilder::new(
        FnHeader {
            callable,
            name,
            origin: ast.origin_span(fn_id),
            origin_ast: Some(fn_id),
            params: param_syms,
            scope: fn_scope,
        },
        ast,
        file_id,
        resolver,
        incomplete,
    );
    if let Some(params) = params_node {
        builder.assign_defaults(params);
    }
    match body_stmts {
        &[body] if is_lambda => {
            let value = builder.lower_expr(body, false);
            builder.terminate(Terminator::Return(Some(Box::new(value))));
        }
        _ => builder.lower_block_stmts(body_stmts),
    }
    (builder.finish(), fn_scope, body_stmts)
}

/// The parameter list of a function definition or lambda.
pub(crate) fn function_params(ast: &NormalizedAst, function: AstNodeId) -> Option<AstNodeId> {
    let kids = ast.child_ids(function);
    match ast.node(function).kind {
        AstNodeKind::Lambda => (kids.len() > 1).then(|| kids[0]),
        _ => {
            let mut kids = kids.iter().copied();
            kids.find(|&kid| ast.node(kid).kind == AstNodeKind::Parameters)
        }
    }
}

/// Whether `id` is written as a list, tuple or set that is not empty (`[*rest]` may be).
pub(crate) fn is_filled_literal(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let is_list = matches!(
        ast.node(id).detail,
        AstNodeDetail::Container(ContainerKind::List | ContainerKind::Tuple | ContainerKind::Set)
    );
    let is_item = |&item: &AstNodeId| !ast.node_text(item).starts_with('*');
    is_list && ast.child_ids(id).iter().any(is_item)
}

/// The parameters of a list that have a default value: `(name, value)`.
pub(crate) fn param_defaults(
    ast: &NormalizedAst,
    params: AstNodeId,
) -> impl Iterator<Item = (AstNodeId, AstNodeId)> {
    ast.child_ids(params).iter().filter_map(|&param| {
        let &[name, .., last] = ast.child_ids(param) else {
            return None;
        };
        let is_param = ast.node(param).kind == AstNodeKind::Parameter;
        let has_default = is_param && !is_annotation(ast, last);
        has_default.then_some((name, last))
    })
}

/// Whether the expression `id` gives a variable a value.
pub(crate) fn assigns(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let is_assignment = |id| ast.node(id).kind == AstNodeKind::NamedExpr;
    subtree(ast, id).into_iter().any(is_assignment)
}

/// Whether calling `function` only creates a generator or coroutine, which runs later.
fn runs_when_consumed(ast: &NormalizedAst, function: AstNodeId) -> bool {
    fn yields(ast: &NormalizedAst, id: AstNodeId) -> bool {
        match ast.node(id).kind {
            AstNodeKind::Yield => true,
            AstNodeKind::FunctionDef | AstNodeKind::ClassDef | AstNodeKind::Lambda => false,
            _ => ast.child_ids(id).iter().any(|&kid| yields(ast, kid)),
        }
    }
    ast.node_text(function).starts_with("async")
        || (ast.child_ids(function).iter()).any(|&kid| yields(ast, kid))
}

fn collect_param_symbols(
    ast: &NormalizedAst,
    params_node: AstNodeId,
    scope: ScopeId,
    resolver: &mut SymbolResolver<'_>,
    out: &mut Vec<SymbolId>,
) {
    for &child in ast.child_ids(params_node) {
        match ast.node(child).kind {
            AstNodeKind::Identifier => {
                let sym = resolver.define_local(scope, child);
                out.push(sym);
            }
            AstNodeKind::Parameter => {
                // First Identifier inside Parameter is the parameter name (skip type/default).
                if let Some(&ident) = ast
                    .child_ids(child)
                    .iter()
                    .find(|&&c| ast.node(c).kind == AstNodeKind::Identifier)
                {
                    let sym = resolver.define_local(scope, ident);
                    out.push(sym);
                }
            }
            _ => {}
        }
    }
}

struct ScopeFrame {
    locals: FxHashMap<String, SymbolId>,
    globals: FxHashMap<String, ()>,
    nonlocals: FxHashMap<String, ()>,
}

struct SymbolResolver<'a> {
    ast: &'a NormalizedAst,
    symbols: FileSymbols,
    frames: Vec<ScopeFrame>,
    module_scope: ScopeId,
    /// The scope around each lambda.
    lambda_scopes: FxHashMap<AstNodeId, ScopeId>,
    /// For a parameter: the variable that keeps its default value, which the code around the
    /// function sets when it defines the function.
    defaults: FxHashMap<AstNodeId, SymbolId>,
}

impl<'a> SymbolResolver<'a> {
    fn new(ast: &'a NormalizedAst) -> Self {
        Self {
            ast,
            symbols: FileSymbols::default(),
            frames: Vec::new(),
            module_scope: ScopeId(0),
            lambda_scopes: FxHashMap::default(),
            defaults: FxHashMap::default(),
        }
    }

    fn push_scope(
        &mut self,
        parent: Option<ScopeId>,
        is_module: bool,
        callable: Option<CallableId>,
    ) -> ScopeId {
        let id = ScopeId(self.symbols.scopes.len() as u32);
        if is_module {
            self.module_scope = id;
        }
        self.symbols.scopes.push(ScopeInfo {
            parent,
            is_module,
            callable,
        });
        self.frames.push(ScopeFrame {
            locals: FxHashMap::default(),
            globals: FxHashMap::default(),
            nonlocals: FxHashMap::default(),
        });
        id
    }

    fn define_local(&mut self, scope: ScopeId, ident_node: AstNodeId) -> SymbolId {
        let name = self.ast.node_text(ident_node).to_string();
        let def_span = self.ast.node(ident_node).span;
        let frame = &mut self.frames[scope.0 as usize];
        if let Some(&existing) = frame.locals.get(&name) {
            self.symbols.node_symbols.insert(ident_node, existing);
            return existing;
        }
        let id = SymbolId(self.symbols.symbols.len() as u32);
        let is_module = self.symbols.scopes[scope.0 as usize].is_module;
        self.symbols.symbols.push(SymbolInfo {
            name: name.clone(),
            scope,
            is_global: is_module,
            def_span,
        });
        frame.locals.insert(name, id);
        self.symbols.node_symbols.insert(ident_node, id);
        id
    }

    /// The variable of `scope` that keeps the default value of `param`.
    fn default_of(&mut self, scope: ScopeId, param: AstNodeId) -> SymbolId {
        if let Some(&known) = self.defaults.get(&param) {
            return known;
        }
        let id = SymbolId(self.symbols.symbols.len() as u32);
        self.symbols.symbols.push(SymbolInfo {
            name: self.ast.node_text(param).to_string(),
            scope,
            is_global: false,
            def_span: self.ast.node(param).span,
        });
        self.defaults.insert(param, id);
        id
    }

    fn resolve_or_create_global(&mut self, ident_node: AstNodeId) -> SymbolId {
        let mod_scope = self.module_scope;
        let sym = self.define_local(mod_scope, ident_node);
        self.symbols.symbols[sym.0 as usize].is_global = true;
        sym
    }

    fn resolve_name(&mut self, scope: ScopeId, ident_node: AstNodeId) -> (SymbolId, VarBase) {
        let name = self.ast.node_text(ident_node);
        let frame = &self.frames[scope.0 as usize];
        if frame.globals.contains_key(name) {
            let sym = self.resolve_or_create_global(ident_node);
            return (sym, VarBase::Global(sym));
        }
        if frame.nonlocals.contains_key(name) {
            let mut cur = self.symbols.scopes[scope.0 as usize].parent;
            while let Some(sc) = cur {
                if self.symbols.scopes[sc.0 as usize].is_module {
                    break;
                }
                if let Some(&sym) = self.frames[sc.0 as usize].locals.get(name) {
                    self.symbols.node_symbols.insert(ident_node, sym);
                    return (sym, VarBase::Local(sym));
                }
                cur = self.symbols.scopes[sc.0 as usize].parent;
            }
        }
        if let Some(&sym) = frame.locals.get(name) {
            self.symbols.node_symbols.insert(ident_node, sym);
            let is_mod = self.symbols.scopes[scope.0 as usize].is_module;
            let base = if is_mod {
                VarBase::Global(sym)
            } else {
                VarBase::Local(sym)
            };
            return (sym, base);
        }
        // Walk enclosing scopes. What one of them declares `global` is so for this one too.
        let mut cur = self.symbols.scopes[scope.0 as usize].parent;
        while let Some(sc) = cur
            && !self.frames[sc.0 as usize].globals.contains_key(name)
        {
            if let Some(&sym) = self.frames[sc.0 as usize].locals.get(name) {
                self.symbols.node_symbols.insert(ident_node, sym);
                let is_mod = self.symbols.scopes[sc.0 as usize].is_module;
                let base = if is_mod {
                    VarBase::Global(sym)
                } else {
                    VarBase::Local(sym)
                };
                return (sym, base);
            }
            cur = self.symbols.scopes[sc.0 as usize].parent;
        }
        // Unknown / external free name (e.g., `request`, `subprocess`, `html`).
        let sym = self.resolve_or_create_global(ident_node);
        (sym, VarBase::Global(sym))
    }

    fn bind_target(&mut self, scope: ScopeId, ident_node: AstNodeId) -> (SymbolId, VarBase) {
        let name = self.ast.node_text(ident_node);
        if self.frames[scope.0 as usize].globals.contains_key(name) {
            let sym = self.resolve_or_create_global(ident_node);
            return (sym, VarBase::Global(sym));
        }
        if self.frames[scope.0 as usize].nonlocals.contains_key(name) {
            let (sym, base) = self.resolve_name(scope, ident_node);
            return (sym, base);
        }
        let sym = self.define_local(scope, ident_node);
        let is_mod = self.symbols.scopes[scope.0 as usize].is_module;
        let base = if is_mod {
            VarBase::Global(sym)
        } else {
            VarBase::Local(sym)
        };
        (sym, base)
    }

    /// Whether a function around `scope` has a variable with this name.
    fn is_variable_around(&self, scope: ScopeId, ident_node: AstNodeId) -> bool {
        let name = self.ast.node_text(ident_node);
        let parent = |scope: &ScopeId| self.symbols.scopes[scope.0 as usize].parent;
        let around = std::iter::successors(parent(&scope), parent);
        let mut functions = around.filter(|&scope| scope != self.module_scope);
        functions.any(|scope| self.frames[scope.0 as usize].locals.contains_key(name))
    }

    fn collect_scope_decls(&mut self, scope: ScopeId, nodes: &[AstNodeId]) {
        for &id in nodes {
            self.collect_decls_recursive(scope, id);
        }
    }

    fn collect_decls_recursive(&mut self, scope: ScopeId, id: AstNodeId) {
        let node = self.ast.node(id);
        match node.kind {
            // Do not descend into nested scopes.
            AstNodeKind::FunctionDef | AstNodeKind::ClassDef => {
                if let Some(name) = self.inner_name(scope, id) {
                    self.collect_target_idents(scope, name);
                }
            }
            AstNodeKind::Decorated => {
                if let Some(&definition) = self.ast.child_ids(id).last() {
                    self.collect_decls_recursive(scope, definition);
                }
            }
            AstNodeKind::Lambda | AstNodeKind::Comprehension => {}
            AstNodeKind::ControlJump => {
                if node.detail == AstNodeDetail::Jump(JumpKind::Global) {
                    for &c in self.ast.child_ids(id) {
                        if self.ast.node(c).kind == AstNodeKind::Identifier {
                            let name = self.ast.node_text(c).to_string();
                            self.frames[scope.0 as usize].globals.insert(name, ());
                        }
                    }
                } else if node.detail == AstNodeDetail::Jump(JumpKind::Nonlocal) {
                    for &c in self.ast.child_ids(id) {
                        if self.ast.node(c).kind == AstNodeKind::Identifier {
                            let name = self.ast.node_text(c).to_string();
                            self.frames[scope.0 as usize].nonlocals.insert(name, ());
                        }
                    }
                }
            }
            // The name table says what an import binds. It only matters here if it hides a variable.
            AstNodeKind::Import => {
                for name in imported_names(self.ast, id) {
                    if self.is_variable_around(scope, name) {
                        self.collect_target_idents(scope, name);
                    }
                }
            }
            AstNodeKind::Assign => {
                let (targets, value) = assignment_parts(self.ast, id);
                for (_, target) in targets {
                    self.collect_target_idents(scope, target);
                }
                if let Some(value) = value {
                    self.collect_decls_recursive(scope, value);
                }
            }
            AstNodeKind::AugAssign => {
                let kids = self.ast.child_ids(id);
                if kids.len() >= 2 {
                    self.collect_target_idents(scope, kids[0]);
                    self.collect_decls_recursive(scope, kids[1]);
                }
            }
            AstNodeKind::NamedExpr => {
                let kids = self.ast.child_ids(id);
                if kids.len() >= 2 {
                    self.collect_target_idents(scope, kids[0]);
                    self.collect_decls_recursive(scope, kids[1]);
                }
            }
            AstNodeKind::Loop if node.detail == AstNodeDetail::Loop(LoopKind::For) => {
                let kids = self.ast.child_ids(id);
                if !kids.is_empty() {
                    self.collect_target_idents(scope, kids[0]);
                    for &k in &kids[1..] {
                        self.collect_decls_recursive(scope, k);
                    }
                }
            }
            AstNodeKind::Container
                if node.detail == AstNodeDetail::Container(ContainerKind::AsTarget) =>
            {
                for &c in self.ast.child_ids(id) {
                    self.collect_target_idents(scope, c);
                }
            }
            AstNodeKind::Except => {
                let kids = self.ast.child_ids(id);
                if kids.len() >= 3
                    && self.ast.node(kids[kids.len() - 1]).kind == AstNodeKind::Block
                    && self.ast.node(kids[kids.len() - 2]).kind == AstNodeKind::Identifier
                {
                    let target = kids[kids.len() - 2];
                    let name = self.ast.node_text(target).to_string();
                    if !self.frames[scope.0 as usize].globals.contains_key(&name) {
                        self.define_local(scope, target);
                    }
                }
                for &k in kids {
                    self.collect_decls_recursive(scope, k);
                }
            }
            _ => {
                let kids = self.ast.child_ids(id).to_vec();
                for k in kids {
                    self.collect_decls_recursive(scope, k);
                }
            }
        }
    }

    /// The name of the function or class `definition`, unless it is one of the module.
    fn inner_name(&self, scope: ScopeId, definition: AstNodeId) -> Option<AstNodeId> {
        let mut kids = self.ast.child_ids(definition).iter().copied();
        let name = kids.find(|&kid| self.ast.node(kid).kind == AstNodeKind::Identifier)?;
        (!self.symbols.scopes[scope.0 as usize].is_module).then_some(name)
    }

    fn collect_target_idents(&mut self, scope: ScopeId, target: AstNodeId) {
        let node = self.ast.node(target);
        match node.kind {
            AstNodeKind::Identifier => {
                let name = self.ast.node_text(target);
                if !self.frames[scope.0 as usize].globals.contains_key(name)
                    && !self.frames[scope.0 as usize].nonlocals.contains_key(name)
                {
                    self.define_local(scope, target);
                }
            }
            // `Parameter` is `*rest`.
            AstNodeKind::Container | AstNodeKind::Parameter => {
                let kids = self.ast.child_ids(target).to_vec();
                for k in kids {
                    self.collect_target_idents(scope, k);
                }
            }
            _ => {}
        }
    }
}

#[derive(Copy, Clone)]
struct LoopTargets {
    continue_bb: BasicBlockId,
    break_bb: BasicBlockId,
    /// The number of `try` bodies around the loop.
    tries: usize,
}

/// The body of a `try`, or a handler or `else` of one that has a `finally`.
#[derive(Copy, Clone)]
struct Guarded {
    /// Where an exception in it goes: to the handlers, or to the `finally`.
    exception_bb: BasicBlockId,
    has_handlers: bool,
    finally_node: Option<AstNodeId>,
    /// The number of loops around it.
    loops: usize,
}

/// How deep `finally` clauses can be inside each other and still be lowered once for each way to
/// leave their `try`. The number of copies doubles with every level.
const MAX_FINALLY_DEPTH: u32 = 2;

struct FnHeader {
    callable: CallableId,
    name: Option<String>,
    origin: OriginSpan,
    origin_ast: Option<AstNodeId>,
    params: Vec<SymbolId>,
    scope: ScopeId,
}

struct CfgBuilder<'a, 'r> {
    ast: &'a NormalizedAst,
    file_id: FileId,
    callable: CallableId,
    name: Option<String>,
    origin: OriginSpan,
    origin_ast: Option<AstNodeId>,
    params: Vec<SymbolId>,
    scope: ScopeId,
    /// In the body of a class: its scope, and the one that the functions in it see instead.
    class: Option<(ScopeId, ScopeId)>,
    resolver: &'r mut SymbolResolver<'a>,
    incomplete: &'r mut Vec<IncompleteSiteKey>,
    blocks: Vec<BasicBlock>,
    edges: Vec<(BasicBlockId, BasicBlockId, EdgeKind)>,
    current_bb: BasicBlockId,
    terminated: bool,
    exit_bb: BasicBlockId,
    next_instr_id: u32,
    next_temp_id: u32,
    loop_stack: Vec<LoopTargets>,
    try_stack: Vec<Guarded>,
    /// Where exceptions go that already sees what the variables hold now.
    seen_by: Option<BasicBlockId>,
    /// The number of `finally` clauses around the current code.
    finally_depth: u32,
    unreached: Vec<ByteSpan>,
    /// What becomes [`FunctionCfg::imported_receivers`].
    imported_receivers: FxHashMap<IlNodeId, ImportedReceiver>,
    /// What becomes [`FunctionCfg::indexes`].
    indexes: FxHashMap<AstNodeId, Vec<Rval>>,
    /// What becomes [`FunctionCfg::full_names`].
    full_names: BTreeMap<AstNodeId, octo_core::LibraryName>,
    /// What becomes [`FunctionCfg::one_value_calls`].
    one_value_calls: FxHashSet<AstNodeId>,
}

impl<'a, 'r> CfgBuilder<'a, 'r> {
    fn new(
        header: FnHeader,
        ast: &'a NormalizedAst,
        file_id: FileId,
        resolver: &'r mut SymbolResolver<'a>,
        incomplete: &'r mut Vec<IncompleteSiteKey>,
    ) -> Self {
        let entry = BasicBlock {
            id: BasicBlockId(0),
            instrs: Vec::new(),
            terminator: Terminator::Unreachable,
        };
        let exit = BasicBlock {
            id: BasicBlockId(1),
            instrs: Vec::new(),
            terminator: Terminator::Return(None),
        };
        Self {
            ast,
            file_id,
            callable: header.callable,
            name: header.name,
            origin: header.origin,
            origin_ast: header.origin_ast,
            params: header.params,
            scope: header.scope,
            class: None,
            resolver,
            incomplete,
            blocks: vec![entry, exit],
            edges: Vec::new(),
            current_bb: BasicBlockId(0),
            terminated: false,
            exit_bb: BasicBlockId(1),
            next_instr_id: 0,
            next_temp_id: 0,
            loop_stack: Vec::new(),
            try_stack: Vec::new(),
            seen_by: None,
            finally_depth: 0,
            unreached: Vec::new(),
            imported_receivers: Default::default(),
            indexes: Default::default(),
            full_names: Default::default(),
            one_value_calls: Default::default(),
        }
    }

    fn new_block(&mut self) -> BasicBlockId {
        let id = BasicBlockId(self.blocks.len() as u32);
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
        self.seen_by = None;
    }

    /// Where an exception at this place goes, unless it ends the function.
    fn exception_bb(&self) -> Option<BasicBlockId> {
        self.try_stack.last().map(|guarded| guarded.exception_bb)
    }

    fn exception_edge(&mut self, from: BasicBlockId, to: BasicBlockId) {
        self.edges.push((from, to, EdgeKind::Exception));
    }

    /// Expects an exception at this place, so that a handler sees what the variables hold here.
    fn may_raise(&mut self) {
        let handler = self.exception_bb();
        if self.terminated || self.seen_by == handler {
            return;
        }
        let Some(handler) = handler else {
            return;
        };
        let next = self.new_block();
        self.exception_edge(self.current_bb, handler);
        self.terminate(Terminator::Goto(next));
        self.switch_to(next);
        self.seen_by = Some(handler);
    }

    fn terminate(&mut self, term: Terminator) {
        let raises = match &term {
            // Any object can decide whether it is true.
            Terminator::Branch { cond, .. } => !matches!(cond.kind, RvalKind::Literal),
            Terminator::Return(Some(value)) | Terminator::Throw(Some(value)) => can_raise(value),
            _ => false,
        };
        if raises {
            self.may_raise();
        }
        if self.terminated {
            return;
        }
        let from = self.current_bb;
        match &term {
            Terminator::Goto(to) => self.edges.push((from, *to, EdgeKind::Normal)),
            Terminator::Branch {
                then_bb, else_bb, ..
            } => {
                self.edges.push((from, *then_bb, EdgeKind::BranchTrue));
                self.edges.push((from, *else_bb, EdgeKind::BranchFalse));
            }
            Terminator::Return(_) => self.edges.push((from, self.exit_bb, EdgeKind::Normal)),
            Terminator::Throw(_) => {
                let to = self.exception_bb().unwrap_or(self.exit_bb);
                self.exception_edge(from, to);
            }
            Terminator::Unreachable => {}
        }
        self.blocks[from.0 as usize].terminator = term;
        self.terminated = true;
    }

    fn emit_back_edge(&mut self, to: BasicBlockId) {
        if self.terminated {
            return;
        }
        let from = self.current_bb;
        self.edges.push((from, to, EdgeKind::BackEdge));
        self.blocks[from.0 as usize].terminator = Terminator::Goto(to);
        self.terminated = true;
    }

    fn fresh_temp(&mut self) -> TempId {
        let id = TempId(self.next_temp_id);
        self.next_temp_id += 1;
        id
    }

    fn push_instr(
        &mut self,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
        is_statement_step: bool,
        is_synthetic: bool,
        kind: IlInstrKind,
    ) -> IlNodeId {
        let (raises, changes, runs_code) = match &kind {
            IlInstrKind::Assign { dst, src } => (
                !dst.offsets.is_empty() || can_raise(src),
                !matches!(dst.base, VarBase::Temp(_)) || !dst.offsets.is_empty(),
                false,
            ),
            // It only creates an inner function.
            IlInstrKind::Call(call) if matches!(call.callee, CallTarget::Inner { .. }) => {
                (false, true, false)
            }
            IlInstrKind::Call(_) => (true, true, true),
            IlInstrKind::Opaque { .. } => (true, false, false),
        };
        if raises {
            self.may_raise();
        }
        let id = IlNodeId(self.next_instr_id);
        self.next_instr_id += 1;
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
        if changes {
            self.seen_by = None;
        }
        // A call can change something and raise after that.
        if runs_code {
            self.may_raise();
        }
        id
    }

    /// Keeps `value` in a temporary, so that later assignments do not change it.
    fn keep(&mut self, value: Rval, node: AstNodeId) -> Rval {
        let origin = self.ast.origin_span(node);
        let kept = Lval::temp(self.fresh_temp(), Some(node), origin);
        let kind = IlInstrKind::Assign {
            dst: kept.clone(),
            src: value,
        };
        self.push_instr(Some(node), origin, false, true, kind);
        Rval::new(Some(node), origin, RvalKind::Var(kept))
    }

    /// See [`Nesting::returns_unfollowed`](octo_core::Nesting::returns_unfollowed).
    fn returns_unfollowed(&self) -> bool {
        let is_lambda = |id| self.ast.node(id).kind == AstNodeKind::Lambda;
        let frame = &self.resolver.frames[self.scope.0 as usize];
        self.origin_ast.is_some_and(is_lambda)
            || !frame.nonlocals.is_empty()
            || !frame.globals.is_empty()
    }

    fn finish(mut self) -> FunctionCfg {
        let nesting = Nesting {
            returns_unfollowed: self.returns_unfollowed(),
            ..Default::default()
        };
        if !self.terminated {
            self.terminate(Terminator::Return(None));
        }
        let (live_out_words, live_out) =
            compute_temp_liveness(&self.blocks, &self.edges, self.next_temp_id, &self.indexes);
        FunctionCfg {
            param_spans: Vec::new(),
            callable: self.callable,
            file: self.file_id,
            name: self.name,
            origin: self.origin,
            origin_ast: self.origin_ast,
            params: self.params,
            entry: BasicBlockId(0),
            exit: self.exit_bb,
            blocks: self.blocks,
            edges: self.edges,
            live_out_words,
            live_out,
            indirect_call_targets: std::collections::BTreeMap::new(),
            full_names: self.full_names,
            one_value_calls: self.one_value_calls,
            chain_bases: Default::default(),
            indexes: self.indexes,
            staged: Default::default(),
            changed_since_base: Default::default(),
            second_names: Default::default(),
            pointees: Default::default(),
            written_deeper: Default::default(),
            address_args: Default::default(),
            whole_args: Default::default(),
            imported_receivers: self.imported_receivers,
            written_through: Default::default(),
            unfollowed: Default::default(),
            nesting,
            unreached: self.unreached,
        }
    }

    fn lower_block_stmts(&mut self, stmts: &[AstNodeId]) {
        for &stmt in stmts {
            if self.terminated {
                self.unreached.push(self.ast.node(stmt).span);
                continue;
            }
            self.lower_stmt(stmt);
        }
    }

    /// Lowers the definition of a function or class in a function.
    fn define_inner(&mut self, id: AstNodeId) {
        if self.ast.node(id).kind != AstNodeKind::FunctionDef {
            // From a decorator or a base class.
            self.may_raise();
        }
        match self.ast.node(id).kind {
            AstNodeKind::FunctionDef => {
                let value = self.create_inner_function(id, runs_when_consumed(self.ast, id));
                self.assign_inner_function(id, value);
            }
            AstNodeKind::Decorated => {
                let kids = self.ast.child_ids(id).to_vec();
                let Some((&definition, decorators)) = kids.split_last() else {
                    return;
                };
                let mut value = Vec::new();
                for &decorator in decorators {
                    let kids = self.ast.child_ids(decorator).to_vec();
                    value.extend(kids.into_iter().map(|kid| self.lower_expr(kid, false)));
                }
                if self.ast.node(definition).kind == AstNodeKind::FunctionDef {
                    // What a decorator makes of the function is not known.
                    value.push(self.create_inner_function(definition, true));
                    let origin = self.ast.origin_span(id);
                    let value = Rval::new(None, origin, RvalKind::Container(value));
                    self.assign_inner_function(definition, value);
                } else {
                    self.define_inner(definition);
                }
            }
            AstNodeKind::ClassDef => {
                let kids = self.ast.child_ids(id).to_vec();
                let body = kids
                    .iter()
                    .find(|&&kid| self.ast.node(kid).kind == AstNodeKind::Block);
                for &kid in &kids[1..] {
                    if Some(&kid) != body {
                        self.lower_expr(kid, false);
                    }
                }
                let Some(&body) = body else {
                    return;
                };
                // The names a class defines are only visible in its own statements.
                let outer = (self.scope, self.class);
                let around = self.scope_for_functions();
                let stmts = self.ast.child_ids(body).to_vec();
                let class = self
                    .resolver
                    .push_scope(Some(around), false, Some(self.callable));
                self.resolver.collect_scope_decls(class, &stmts);
                (self.scope, self.class) = (class, Some((class, around)));
                self.lower_block_stmts(&stmts);
                (self.scope, self.class) = outer;
                self.replace_variable(kids[0]);
            }
            _ => {}
        }
    }

    /// The scope around a function that is defined here.
    fn scope_for_functions(&self) -> ScopeId {
        match self.class {
            Some((class, around)) if class == self.scope => around,
            _ => self.scope,
        }
    }

    /// Lowers the creation of the function that `function` defines, and returns its value.
    fn create_inner_function(&mut self, function: AstNodeId, escapes: bool) -> Rval {
        // A method is called through its class.
        let escapes = escapes || self.class.is_some();
        let params = function_params(self.ast, function);
        let defaults = params.map(|params| param_defaults(self.ast, params).collect::<Vec<_>>());
        for (param, value) in defaults.into_iter().flatten() {
            let value = self.lower_expr(value, false);
            if matches!(value.kind, RvalKind::Literal) {
                continue;
            }
            let origin = self.ast.origin_span(param);
            let copy = self.resolver.default_of(self.scope, param);
            let dst = Lval::local(copy, None, origin);
            let kind = IlInstrKind::Assign { dst, src: value };
            self.push_instr(None, origin, false, true, kind);
        }
        let origin = self.ast.origin_span(function);
        let dst = Lval::temp(self.fresh_temp(), Some(function), origin);
        let kind = IlInstrKind::inner_function(dst.clone(), function, escapes);
        self.push_instr(Some(function), origin, false, true, kind);
        Rval::new(Some(function), origin, RvalKind::Var(dst))
    }

    fn assign_inner_function(&mut self, function: AstNodeId, value: Rval) {
        if let Some(name) = self.resolver.inner_name(self.scope, function) {
            let origin = self.ast.origin_span(name);
            let (sym, base) = self.resolver.bind_target(self.scope, name);
            let mut dst = Lval::local(sym, Some(name), origin);
            dst.base = base;
            let kind = IlInstrKind::Assign { dst, src: value };
            self.push_instr(None, origin, false, true, kind);
        }
    }

    /// Gives parameters that may be left out of a call the default values that were kept when the
    /// function was defined.
    fn assign_defaults(&mut self, params: AstNodeId) {
        let kept: Vec<(AstNodeId, SymbolId)> = param_defaults(self.ast, params)
            .filter_map(|(param, _)| Some((param, *self.resolver.defaults.get(&param)?)))
            .collect();
        if kept.is_empty() {
            return;
        }
        let assign = self.new_block();
        let body = self.new_block();
        self.terminate(Terminator::Branch {
            cond: Box::new(Rval::new(None, self.origin, RvalKind::Literal)),
            then_bb: assign,
            else_bb: body,
        });
        self.switch_to(assign);
        for (param, copy) in kept {
            let origin = self.ast.origin_span(param);
            let value = Rval::new(None, origin, RvalKind::Var(Lval::local(copy, None, origin)));
            let (sym, _) = self.resolver.bind_target(self.scope, param);
            let dst = Lval::local(sym, None, origin);
            let kind = IlInstrKind::Assign { dst, src: value };
            self.push_instr(None, origin, false, true, kind);
        }
        self.terminate(Terminator::Goto(body));
        self.switch_to(body);
    }

    fn lower_stmt(&mut self, id: AstNodeId) {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);

        match node.kind {
            AstNodeKind::Module | AstNodeKind::Block => {
                let kids = self.ast.child_ids(id).to_vec();
                self.lower_block_stmts(&kids);
            }
            // Nested definitions are lowered as separate FunctionCfgs, and those of a module are
            // not inner functions.
            AstNodeKind::FunctionDef | AstNodeKind::Decorated | AstNodeKind::ClassDef
                if self.scope != self.resolver.module_scope =>
            {
                self.define_inner(id);
            }
            AstNodeKind::FunctionDef | AstNodeKind::ClassDef | AstNodeKind::Decorated => {}
            AstNodeKind::Import => {
                self.may_raise();
                for name in imported_names(self.ast, id) {
                    // Importing something again leaves its attributes as they are.
                    if self.is_variable(name) && !self.ast.names.is_repeated(name) {
                        self.replace_variable(name);
                    }
                }
            }
            AstNodeKind::Assign => {
                let (targets, Some(value)) = assignment_parts(self.ast, id) else {
                    return;
                };
                let mut rhs = self.lower_expr(value, false);
                let is_single =
                    matches!(targets[..], [(_, target)] if !is_unpacked(self.ast, target));
                let is_kept = match &rhs.kind {
                    RvalKind::Literal => true,
                    RvalKind::Var(lval) => lval.offsets.is_empty(),
                    _ => false,
                };
                if !is_single && !is_kept {
                    rhs = self.keep(rhs, value);
                }
                // What changes the value through one name is not seen through the other.
                if targets.len() > 1 && !matches!(rhs.kind, RvalKind::Literal) {
                    self.report_unfollowed(id);
                }
                for (stmt, target) in targets {
                    self.assign_target(target, rhs.clone(), stmt, self.ast.origin_span(stmt));
                }
            }
            AstNodeKind::AugAssign => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() >= 2 {
                    let rhs = self.lower_expr(kids[1], false);
                    if let Some(dst) = self.lower_lval(kids[0]) {
                        let cur = Rval::new(Some(kids[0]), dst.origin, RvalKind::Var(dst.clone()));
                        let combined = Rval::new(
                            Some(id),
                            origin,
                            RvalKind::Binary(Box::new(cur), Box::new(rhs)),
                        );
                        self.push_instr(
                            Some(id),
                            origin,
                            true,
                            false,
                            IlInstrKind::Assign { dst, src: combined },
                        );
                    }
                }
            }
            AstNodeKind::ExprStmt => {
                let kids = self.ast.child_ids(id).to_vec();
                for (i, &k) in kids.iter().enumerate() {
                    let is_last = i + 1 == kids.len();
                    if can_raise(&self.lower_expr(k, is_last)) {
                        self.may_raise();
                    }
                }
            }
            AstNodeKind::Return | AstNodeKind::Raise => {
                let value = self.ast.child_ids(id).first().copied();
                let value = value.map(|value| self.lower_expr(value, false));
                match node.kind {
                    AstNodeKind::Return => self.leave_function(id, value, Terminator::Return),
                    _ => self.raise(id, value),
                }
            }
            AstNodeKind::Assert if assigns(self.ast, id) => {
                let kids = self.ast.child_ids(id).to_vec();
                let [holds, fails] = std::array::from_fn(|_| self.new_block());
                self.lower_condition(kids[0], holds, fails);
                self.switch_to(fails);
                for &message in &kids[1..] {
                    self.lower_expr(message, false);
                }
                self.raise(id, None);
                self.switch_to(holds);
            }
            AstNodeKind::Assert | AstNodeKind::Delete => {
                let kids = self.ast.child_ids(id).to_vec();
                for k in kids {
                    let _ = self.lower_expr(k, false);
                }
                self.may_raise();
            }
            AstNodeKind::ControlJump => match node.detail {
                AstNodeDetail::Jump(JumpKind::Break) => {
                    if let Some(targets) = self.loop_stack.last().copied() {
                        self.leave_tries(targets.tries, |b| {
                            b.terminate(Terminator::Goto(targets.break_bb));
                        });
                    }
                }
                AstNodeDetail::Jump(JumpKind::Continue) => {
                    if let Some(targets) = self.loop_stack.last().copied() {
                        self.leave_tries(targets.tries, |b| b.emit_back_edge(targets.continue_bb));
                    }
                }
                _ => {}
            },
            AstNodeKind::If => self.lower_if(id),
            AstNodeKind::Loop => match node.detail {
                AstNodeDetail::Loop(LoopKind::For) => self.lower_for(id),
                AstNodeDetail::Loop(LoopKind::While) => self.lower_while(id),
                _ => {}
            },
            AstNodeKind::Try => self.lower_try(id),
            AstNodeKind::With => self.lower_with(id),
            AstNodeKind::Opaque(code) => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut inputs: Vec<Rval> = kids
                    .into_iter()
                    .map(|k| self.lower_expr(k, false))
                    .collect();
                inputs.extend(names_in(self.ast, id, |name| self.lower_expr(name, false)));
                self.push_instr(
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

    fn lower_if(&mut self, if_id: AstNodeId) {
        let kids = self.ast.child_ids(if_id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let join_bb = self.new_block();
        let mut cond_node = kids[0];
        let mut then_node = kids[1];
        let mut clauses: Vec<AstNodeId> = kids[2..].to_vec();

        loop {
            let then_bb = self.new_block();
            let else_bb = self.new_block();
            self.lower_condition(cond_node, then_bb, else_bb);

            self.switch_to(then_bb);
            self.lower_stmt(then_node);
            if !self.terminated {
                self.terminate(Terminator::Goto(join_bb));
            }

            self.switch_to(else_bb);
            if clauses.is_empty() {
                self.terminate(Terminator::Goto(join_bb));
                break;
            }
            let next_clause = clauses.remove(0);
            let detail = self.ast.node(next_clause).detail;
            let ckids = self.ast.child_ids(next_clause).to_vec();
            if detail == AstNodeDetail::Clause(ClauseKind::Elif) && ckids.len() >= 2 {
                // Evaluate `elif` condition directly in `else_bb` so walrus `:=` bindings persist!
                cond_node = ckids[0];
                then_node = ckids[1];
                continue;
            } else {
                // `else` clause.
                self.lower_block_stmts(&ckids);
                if !self.terminated {
                    self.terminate(Terminator::Goto(join_bb));
                }
                break;
            }
        }

        self.switch_to(join_bb);
    }

    fn lower_for(&mut self, for_id: AstNodeId) {
        let kids = self.ast.child_ids(for_id).to_vec();
        if kids.len() < 3 {
            return;
        }
        let target = kids[0];
        let iterable = kids[1];
        let body = kids[2];
        let else_clause = kids.get(3).copied();

        let iter_rv = self.lower_expr(iterable, false);
        let origin = self.ast.origin_span(for_id);
        let header = |b: &mut Self, body_bb, else_bb| {
            b.may_raise();
            b.terminate(Terminator::Branch {
                cond: Box::new(Rval::new(Some(for_id), origin, RvalKind::Literal)),
                then_bb: body_bb,
                else_bb,
            });
        };
        if is_filled_literal(self.ast, iterable) {
            // The loop runs, so the target surely gets a value.
            self.assign_target(target, iter_rv.clone(), for_id, origin);
        }
        self.lower_loop_common(else_clause, header, |b| {
            b.assign_target(target, iter_rv, for_id, origin);
            b.lower_stmt(body);
        });
    }

    fn lower_while(&mut self, while_id: AstNodeId) {
        let kids = self.ast.child_ids(while_id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let cond_node = kids[0];
        let body = kids[1];
        let else_clause = kids.get(2).copied();

        let header =
            |b: &mut Self, body_bb, else_bb| b.lower_condition(cond_node, body_bb, else_bb);
        self.lower_loop_common(else_clause, header, |b| b.lower_stmt(body));
    }

    fn lower_loop_common(
        &mut self,
        else_clause: Option<AstNodeId>,
        lower_header: impl FnOnce(&mut Self, BasicBlockId, BasicBlockId),
        lower_body: impl FnOnce(&mut Self),
    ) {
        let header_bb = self.new_block();
        let body_bb = self.new_block();
        let after_bb = self.new_block();
        let else_bb = else_clause.map(|_| self.new_block());

        self.terminate(Terminator::Goto(header_bb));
        self.switch_to(header_bb);

        lower_header(self, body_bb, else_bb.unwrap_or(after_bb));

        self.loop_stack.push(LoopTargets {
            continue_bb: header_bb,
            break_bb: after_bb,
            tries: self.try_stack.len(),
        });
        self.switch_to(body_bb);
        lower_body(self);
        if !self.terminated {
            self.emit_back_edge(header_bb);
        }
        self.loop_stack.pop();

        if let (Some(ec), Some(ebb)) = (else_clause, else_bb) {
            self.switch_to(ebb);
            let ekids = self.ast.child_ids(ec).to_vec();
            self.lower_block_stmts(&ekids);
            if !self.terminated {
                self.terminate(Terminator::Goto(after_bb));
            }
        }

        self.switch_to(after_bb);
    }

    fn lower_try(&mut self, try_id: AstNodeId) {
        let kids = self.ast.child_ids(try_id).to_vec();
        if kids.is_empty() {
            return;
        }
        let try_body = kids[0];
        let mut excepts = Vec::new();
        let mut else_clause = None;
        let mut finally_clause = None;

        for &k in &kids[1..] {
            match self.ast.node(k).kind {
                AstNodeKind::Except => excepts.push(k),
                AstNodeKind::Else => else_clause = Some(k),
                AstNodeKind::Finally => finally_clause = Some(k),
                _ => {}
            }
        }

        let after_bb = self.new_block();
        // The `finally` is lowered once for when nothing was raised or a handler ran, and once for
        // an exception that goes on after it. One that is deep inside others is lowered once.
        let raised_bb = finally_clause.map(|_| self.new_block());
        let is_deep = finally_clause.is_some_and(|clause| self.is_too_deep(clause));
        let end_bb = match raised_bb {
            Some(raised_bb) if is_deep => raised_bb,
            Some(_) => self.new_block(),
            None => after_bb,
        };
        let handlers_bb = (!excepts.is_empty()).then(|| self.new_block());

        let in_finally = raised_bb.map(|bb| self.guarded(bb, false, finally_clause));
        let in_try = handlers_bb.map(|bb| self.guarded(bb, true, finally_clause));
        self.lower_guarded(in_try.or(in_finally), |b| b.lower_stmt(try_body));
        if let Some(clause) = else_clause.filter(|_| !self.terminated) {
            let stmts = self.ast.child_ids(clause).to_vec();
            self.lower_guarded(in_finally, |b| b.lower_block_stmts(&stmts));
        }
        self.terminate(Terminator::Goto(end_bb));

        if let Some(handlers_bb) = handlers_bb {
            let handlers: Vec<_> = excepts.iter().map(|&e| (e, self.new_block())).collect();
            self.switch_to(handlers_bb);
            for &(_, handler_bb) in &handlers[1..] {
                self.exception_edge(handlers_bb, handler_bb);
            }
            // An exception of another type goes on, unless there is an `except:`.
            let is_bare = |&clause: &AstNodeId| self.ast.child_ids(clause).len() == 1;
            if !excepts.iter().any(is_bare)
                && let Some(outer) = raised_bb.or(self.exception_bb())
            {
                self.exception_edge(handlers_bb, outer);
            }
            self.terminate(Terminator::Goto(handlers[0].1));
            for (clause, handler_bb) in handlers {
                self.switch_to(handler_bb);
                self.lower_guarded(in_finally, |b| b.lower_handler(clause));
                self.terminate(Terminator::Goto(end_bb));
            }
        }

        if let (Some(clause), Some(raised_bb)) = (finally_clause, raised_bb) {
            if !is_deep {
                self.switch_to(raised_bb);
                self.lower_finally(clause);
                // What the function did before an exception ends it is not followed.
                self.terminate(if self.try_stack.is_empty() {
                    Terminator::Unreachable
                } else {
                    Terminator::Throw(None)
                });
            }
            self.switch_to(end_bb);
            self.lower_finally(clause);
            self.terminate(Terminator::Goto(after_bb));
        }

        self.switch_to(after_bb);
    }

    /// Lowers what an `except` clause does with the exception, and its body.
    fn lower_handler(&mut self, clause: AstNodeId) {
        let kids = self.ast.child_ids(clause).to_vec();
        let is_block = |&kid: &AstNodeId| self.ast.node(kid).kind == AstNodeKind::Block;
        let Some(block_pos) = kids.iter().rposition(is_block) else {
            return;
        };
        // `except E as e:` -> bind `e` as a fresh local symbol (killing any outer `e`).
        // tree-sitter-python 0.25 wraps `E as e` in `as_pattern` -> `[E, as_pattern_target(e)]`.
        let origin = self.ast.origin_span(clause);
        let src = Rval::new(Some(clause), origin, RvalKind::Literal);
        if block_pos >= 1 {
            let before = kids[block_pos - 1];
            if let Some((_val, target)) = self.unwrap_as_pattern(before) {
                self.assign_target(target, src, clause, origin);
            } else if block_pos >= 2 && self.ast.node(before).kind == AstNodeKind::Identifier {
                self.assign_target(before, src, clause, origin);
            }
        }
        self.lower_stmt(kids[block_pos]);
    }

    fn guarded(
        &self,
        exception_bb: BasicBlockId,
        has_handlers: bool,
        finally_node: Option<AstNodeId>,
    ) -> Guarded {
        Guarded {
            exception_bb,
            has_handlers,
            finally_node,
            loops: self.loop_stack.len(),
        }
    }

    /// Lowers code whose exceptions go where `guarded` says, or where they go around it.
    fn lower_guarded(&mut self, guarded: Option<Guarded>, lower: impl FnOnce(&mut Self)) {
        let Some(guarded) = guarded else {
            return lower(self);
        };
        let (start, known) = (self.current_bb, self.edges.len());
        let exception_bb = guarded.exception_bb;
        self.try_stack.push(guarded);
        lower(self);
        self.try_stack.pop();
        // What handles the exceptions is analyzed even if none is expected.
        if !self.edges[known..]
            .iter()
            .any(|edge| edge.1 == exception_bb)
        {
            self.exception_edge(start, exception_bb);
        }
    }

    /// Whether the `finally` clause is not lowered once for each way to leave its `try`, which is
    /// reported.
    fn is_too_deep(&mut self, clause: AstNodeId) -> bool {
        let is_too_deep = self.finally_depth >= MAX_FINALLY_DEPTH;
        if is_too_deep {
            self.report_unfollowed(clause);
        }
        is_too_deep
    }

    fn report_unfollowed(&mut self, id: AstNodeId) {
        self.incomplete.push(IncompleteSiteKey::new(
            self.file_id,
            self.ast.origin_span(id).range,
            IncompleteCode::UnsupportedLanguageConstruct,
            None,
        ));
    }

    fn lower_finally(&mut self, clause: AstNodeId) {
        if let Some(block) = find_last_block(self.ast, clause) {
            let stmts = self.ast.child_ids(block).to_vec();
            self.finally_depth += 1;
            self.lower_block_stmts(&stmts);
            self.finally_depth -= 1;
        }
    }

    /// Raises an exception with `value` at the statement `id`.
    fn raise(&mut self, id: AstNodeId, value: Option<Rval>) {
        // A handler or a `finally` of this function goes on with the exception.
        if self.try_stack.iter().any(|guarded| guarded.has_handlers) {
            self.terminate(Terminator::Throw(value.map(Box::new)));
        } else {
            self.leave_function(id, value, Terminator::Throw);
        }
    }

    /// Leaves the function with `value` at the statement `id`.
    fn leave_function(
        &mut self,
        id: AstNodeId,
        mut value: Option<Rval>,
        end: fn(Option<Box<Rval>>) -> Terminator,
    ) {
        if self.try_stack.iter().any(|g| g.finally_node.is_some()) {
            value = value.map(|value| self.keep(value, id));
        }
        self.leave_tries(0, |b| b.terminate(end(value.map(Box::new))));
    }

    /// Runs the `finally` clauses of all but the `keep` outermost `try` statements around this
    /// place, and then the `jump` that leaves them.
    fn leave_tries(&mut self, keep: usize, jump: impl FnOnce(&mut Self)) {
        let around = (self.try_stack.clone(), self.loop_stack.clone());
        while self.try_stack.len() > keep
            && !self.terminated
            && let Some(left) = self.try_stack.pop()
        {
            self.loop_stack.truncate(left.loops);
            if let Some(clause) = left.finally_node
                && !self.is_too_deep(clause)
            {
                self.lower_finally(clause);
            }
        }
        jump(self);
        (self.try_stack, self.loop_stack) = around;
    }

    fn lower_with(&mut self, with_id: AstNodeId) {
        let kids = self.ast.child_ids(with_id).to_vec();
        for &kid in &kids {
            match self.ast.node(kid).kind {
                AstNodeKind::With => {
                    // `with_clause` -> `with_item` -> `as_pattern` or expr
                    self.lower_with_items(kid);
                }
                AstNodeKind::Block => {
                    self.lower_stmt(kid);
                }
                _ => {
                    let _ = self.lower_expr(kid, false);
                }
            }
            // Entering or leaving it.
            self.may_raise();
        }
    }

    fn lower_with_items(&mut self, node_id: AstNodeId) {
        let kids = self.ast.child_ids(node_id).to_vec();
        for &kid in &kids {
            let knode = self.ast.node(kid);
            if knode.kind == AstNodeKind::With {
                self.lower_with_items(kid);
            } else if let Some((val_node, target)) = self.unwrap_as_pattern(kid) {
                let val = self.lower_expr(val_node, false);
                self.assign_target(target, val, kid, self.ast.origin_span(kid));
            } else {
                let _ = self.lower_expr(kid, false);
            }
        }
    }

    fn unwrap_as_pattern(&self, id: AstNodeId) -> Option<(AstNodeId, AstNodeId)> {
        let node = self.ast.node(id);
        if node.kind != AstNodeKind::Container
            || node.detail != AstNodeDetail::Container(ContainerKind::AsPattern)
        {
            return None;
        }
        let akids = self.ast.child_ids(id);
        if akids.len() < 2 {
            return None;
        }
        let target_wrap = akids[1];
        let target = if self.ast.node(target_wrap).detail
            == AstNodeDetail::Container(ContainerKind::AsTarget)
        {
            self.ast
                .child_ids(target_wrap)
                .first()
                .copied()
                .unwrap_or(target_wrap)
        } else {
            target_wrap
        };
        Some((akids[0], target))
    }

    /// Whether something in the current scope gives `name` a value that is followed.
    fn is_variable(&self, name: AstNodeId) -> bool {
        let name = self.ast.node_text(name);
        let frame = &self.resolver.frames[self.scope.0 as usize];
        frame.locals.contains_key(name)
            || frame.globals.contains_key(name)
            || frame.nonlocals.contains_key(name)
    }

    /// Gives the variable that `name` binds a value that is not followed.
    fn replace_variable(&mut self, name: AstNodeId) {
        let origin = self.ast.origin_span(name);
        let (_, base) = self.resolver.bind_target(self.scope, name);
        let dst = Lval {
            base,
            offsets: Vec::new(),
            origin_ast: None,
            origin,
        };
        let src = Rval::new(None, origin, RvalKind::Literal);
        let kind = IlInstrKind::Assign { dst, src };
        self.push_instr(None, origin, true, false, kind);
    }

    fn assign_target(
        &mut self,
        target: AstNodeId,
        rhs: Rval,
        stmt_id: AstNodeId,
        stmt_origin: OriginSpan,
    ) {
        if is_unpacked(self.ast, target) {
            self.may_raise();
            let elems = self.ast.child_ids(target).to_vec();
            for elem in elems {
                self.assign_target(elem, rhs.clone(), stmt_id, stmt_origin);
            }
            return;
        }
        if let Some(dst) = self.lower_lval(target) {
            self.push_instr(
                Some(stmt_id),
                stmt_origin,
                true,
                false,
                IlInstrKind::Assign { dst, src: rhs },
            );
        }
    }

    fn lower_lval(&mut self, id: AstNodeId) -> Option<Lval> {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);
        match node.kind {
            AstNodeKind::Identifier => {
                let (_sym, base) = self.resolver.bind_target(self.scope, id);
                Some(Lval {
                    base,
                    offsets: Vec::new(),
                    origin_ast: Some(id),
                    origin,
                })
            }
            AstNodeKind::Attribute => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() >= 2 {
                    let field_name = self.ast.node_text(kids[1]).to_string();
                    if let Some(mut base_lval) = self.lower_lval_read(kids[0]) {
                        base_lval.offsets.push(LvalOffset::Field(field_name));
                        base_lval.origin_ast = Some(id);
                        base_lval.origin = origin;
                        return Some(base_lval);
                    }
                    let rv = self.lower_expr(kids[0], false);
                    let t = self.fresh_temp();
                    self.push_instr(
                        Some(kids[0]),
                        rv.origin,
                        false,
                        true,
                        IlInstrKind::Assign {
                            dst: Lval::temp(t, Some(kids[0]), rv.origin),
                            src: rv,
                        },
                    );
                    return Some(Lval {
                        base: VarBase::Temp(t),
                        offsets: vec![LvalOffset::Field(field_name)],
                        origin_ast: Some(id),
                        origin,
                    });
                }
                None
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if !kids.is_empty() {
                    self.lower_indexes(id, &kids[1..]);
                    if let Some(mut base_lval) = self.lower_lval_read(kids[0]) {
                        base_lval.offsets.push(LvalOffset::DynamicIndex);
                        base_lval.origin_ast = Some(id);
                        base_lval.origin = origin;
                        return Some(base_lval);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Evaluates what an element is read or written with.
    fn lower_indexes(&mut self, element: AstNodeId, indexes: &[AstNodeId]) {
        for &node in indexes {
            let index = self.lower_expr(node, false);
            let at = index.origin;
            // The bounds of `t[a:b]` are no index: the tools do not see them as one.
            if self.ast.node(node).kind != AstNodeKind::Slice {
                self.indexes.entry(element).or_default().push(index.clone());
            }
            if let Some(kind) = unfollowed_index(self.returns_unfollowed(), index) {
                self.push_instr(None, at, false, true, kind);
            }
        }
    }

    fn lower_lval_read(&mut self, id: AstNodeId) -> Option<Lval> {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);
        match node.kind {
            AstNodeKind::Identifier => {
                let (_sym, base) = self.resolver.resolve_name(self.scope, id);
                Some(Lval {
                    base,
                    offsets: Vec::new(),
                    origin_ast: Some(id),
                    origin,
                })
            }
            AstNodeKind::Attribute => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() >= 2 {
                    let field_name = self.ast.node_text(kids[1]).to_string();
                    let mut base_lval = self.lower_lval_read(kids[0])?;
                    base_lval.offsets.push(LvalOffset::Field(field_name));
                    base_lval.origin_ast = Some(id);
                    base_lval.origin = origin;
                    Some(base_lval)
                } else {
                    None
                }
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if !kids.is_empty() {
                    let mut base_lval = self.lower_lval_read(kids[0])?;
                    base_lval.offsets.push(LvalOffset::DynamicIndex);
                    base_lval.origin_ast = Some(id);
                    base_lval.origin = origin;
                    Some(base_lval)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Goes to `then_bb` if `id` is true and to `else_bb` if not. What an operand of `and` or `or`
    /// assigns only holds where that operand has run.
    fn lower_condition(&mut self, id: AstNodeId, then_bb: BasicBlockId, else_bb: BasicBlockId) {
        let kids = self.ast.child_ids(id).to_vec();
        match (self.ast.node(id).kind, &kids[..]) {
            (AstNodeKind::BoolOp, &[a, b]) if assigns(self.ast, id) => {
                let next = self.new_block();
                if self.is_and(id) {
                    self.lower_condition(a, next, else_bb);
                } else {
                    self.lower_condition(a, then_bb, next);
                }
                self.switch_to(next);
                self.lower_condition(b, then_bb, else_bb);
            }
            (AstNodeKind::UnaryOp, &[operand]) if self.is_not(id) && assigns(self.ast, id) => {
                self.lower_condition(operand, else_bb, then_bb);
            }
            _ => {
                let cond = Box::new(self.lower_expr(id, false));
                self.terminate(Terminator::Branch {
                    cond,
                    then_bb,
                    else_bb,
                });
            }
        }
    }

    fn is_and(&self, id: AstNodeId) -> bool {
        self.ast.op_text(id).trim() == "and"
    }

    fn is_not(&self, id: AstNodeId) -> bool {
        self.ast.op_text(id).trim() == "not"
    }

    /// Lowers `a if cond else b`. Only one of `a` and `b` runs.
    fn lower_conditional(&mut self, id: AstNodeId, [a, cond, b]: [AstNodeId; 3]) -> Rval {
        let place = Lval::temp(self.fresh_temp(), Some(id), self.ast.origin_span(id));
        let [then_bb, else_bb, join_bb] = std::array::from_fn(|_| self.new_block());
        self.lower_condition(cond, then_bb, else_bb);
        for (bb, operand) in [(then_bb, a), (else_bb, b)] {
            self.switch_to(bb);
            self.lower_into(&place, id, operand);
            self.terminate(Terminator::Goto(join_bb));
        }
        self.switch_to(join_bb);
        Rval::new(Some(id), place.origin, RvalKind::Var(place))
    }

    /// Lowers `a and b and ...` or `a or b or ...`, where each operand decides whether the next one
    /// runs.
    fn lower_bool_op(&mut self, id: AstNodeId) -> Rval {
        let is_and = self.is_and(id);
        let mut operands = Vec::new();
        let mut first = id;
        while let (AstNodeKind::BoolOp, &[a, b]) =
            (self.ast.node(first).kind, self.ast.child_ids(first))
            && self.is_and(first) == is_and
        {
            operands.push(b);
            first = a;
        }
        operands.push(first);
        let place = Lval::temp(self.fresh_temp(), Some(id), self.ast.origin_span(id));
        let join_bb = self.new_block();
        while let Some(operand) = operands.pop() {
            let value = self.lower_into(&place, id, operand);
            if operands.is_empty() {
                self.terminate(Terminator::Goto(join_bb));
                break;
            }
            let next = self.new_block();
            let (then_bb, else_bb) = if is_and {
                (next, join_bb)
            } else {
                (join_bb, next)
            };
            self.terminate(Terminator::Branch {
                cond: Box::new(value),
                then_bb,
                else_bb,
            });
            self.switch_to(next);
        }
        self.switch_to(join_bb);
        Rval::new(Some(id), place.origin, RvalKind::Var(place))
    }

    /// Lowers `operand` as the value of `id`, which `place` holds.
    fn lower_into(&mut self, place: &Lval, id: AstNodeId, operand: AstNodeId) -> Rval {
        let src = self.lower_expr(operand, false);
        let dst = place.clone();
        let kind = IlInstrKind::Assign { dst, src };
        self.push_instr(Some(id), place.origin, false, true, kind);
        Rval::new(Some(id), place.origin, RvalKind::Var(place.clone()))
    }

    fn lower_expr(&mut self, id: AstNodeId, as_stmt_step: bool) -> Rval {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);
        match node.kind {
            AstNodeKind::Identifier => {
                let (_sym, base) = self.resolver.resolve_name(self.scope, id);
                Rval::new(
                    Some(id),
                    origin,
                    RvalKind::Var(Lval {
                        base,
                        offsets: Vec::new(),
                        origin_ast: Some(id),
                        origin,
                    }),
                )
            }
            AstNodeKind::Literal => Rval::new(Some(id), origin, RvalKind::Literal),
            AstNodeKind::Attribute => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() >= 2 {
                    let field_name = self.ast.node_text(kids[1]).to_string();
                    let recv = self.lower_expr(kids[0], false);
                    match recv.kind {
                        RvalKind::Var(mut lval) => {
                            lval.offsets.push(LvalOffset::Field(field_name));
                            lval.origin_ast = Some(id);
                            lval.origin = origin;
                            Rval::new(Some(id), origin, RvalKind::Var(lval))
                        }
                        _ => {
                            let t = self.fresh_temp();
                            self.push_instr(
                                Some(kids[0]),
                                recv.origin,
                                false,
                                true,
                                IlInstrKind::Assign {
                                    dst: Lval::temp(t, Some(kids[0]), recv.origin),
                                    src: recv,
                                },
                            );
                            Rval::new(
                                Some(id),
                                origin,
                                RvalKind::Var(Lval {
                                    base: VarBase::Temp(t),
                                    offsets: vec![LvalOffset::Field(field_name)],
                                    origin_ast: Some(id),
                                    origin,
                                }),
                            )
                        }
                    }
                } else {
                    Rval::new(Some(id), origin, RvalKind::Literal)
                }
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.is_empty() {
                    return Rval::new(Some(id), origin, RvalKind::Literal);
                }
                let base_rv = self.lower_expr(kids[0], false);
                self.lower_indexes(id, &kids[1..]);
                match base_rv.kind {
                    RvalKind::Var(mut lval) => {
                        lval.offsets.push(LvalOffset::DynamicIndex);
                        lval.origin_ast = Some(id);
                        lval.origin = origin;
                        Rval::new(Some(id), origin, RvalKind::Var(lval))
                    }
                    // A base that no variable holds, as in `[1, 2][i]`: the value is still the
                    // base's, under the element's own node, which is where its index is kept.
                    _ if self.indexes.contains_key(&id) => {
                        Rval::new(Some(id), origin, RvalKind::Container(vec![base_rv]))
                    }
                    _ => base_rv,
                }
            }
            AstNodeKind::Slice => {
                let kids = self.ast.child_ids(id).to_vec();
                let parts: Vec<Rval> = kids
                    .into_iter()
                    .map(|k| self.lower_expr(k, false))
                    .collect();
                Rval::new(Some(id), origin, RvalKind::Container(parts))
            }
            AstNodeKind::Call => self.lower_call(id, as_stmt_step),
            AstNodeKind::BoolOp if self.ast.child_ids(id).len() == 2 && assigns(self.ast, id) => {
                self.lower_bool_op(id)
            }
            AstNodeKind::BinaryOp | AstNodeKind::BoolOp => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() >= 2 {
                    let l = self.lower_expr(kids[0], false);
                    let r = self.lower_expr(kids[1], false);
                    Rval::new(Some(id), origin, RvalKind::Binary(Box::new(l), Box::new(r)))
                } else {
                    Rval::new(Some(id), origin, RvalKind::Literal)
                }
            }
            AstNodeKind::Compare => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut parts = Vec::new();
                for k in kids {
                    if self.ast.node(k).kind != AstNodeKind::Operator {
                        parts.push(self.lower_expr(k, false));
                    }
                }
                self.may_raise();
                Rval::new(Some(id), origin, RvalKind::Container(parts))
            }
            AstNodeKind::UnaryOp | AstNodeKind::Await | AstNodeKind::Yield => {
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&k) = kids.first() {
                    let inner = self.lower_expr(k, false);
                    if node.kind == AstNodeKind::Yield {
                        // Generators are not modeled: a yielded value leaves the analysis here.
                        self.push_instr(
                            Some(id),
                            origin,
                            false,
                            true,
                            IlInstrKind::Opaque {
                                code: IncompleteCode::UnsupportedLanguageConstruct,
                                inputs: vec![inner.clone()],
                                dst: None,
                            },
                        );
                    }
                    Rval::new(Some(id), origin, RvalKind::Unary(Box::new(inner)))
                } else {
                    // What the caller throws into a generator is raised at its `yield`.
                    self.may_raise();
                    Rval::new(Some(id), origin, RvalKind::Literal)
                }
            }
            AstNodeKind::Conditional => match self.ast.child_ids(id) {
                &[a, cond, b, ..] => self.lower_conditional(id, [a, cond, b]),
                _ => Rval::new(Some(id), origin, RvalKind::Literal),
            },
            AstNodeKind::NamedExpr => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() >= 2 {
                    let rhs = self.lower_expr(kids[1], false);
                    if let Some(dst) = self.lower_lval(kids[0]) {
                        self.push_instr(
                            Some(id),
                            origin,
                            true,
                            false,
                            IlInstrKind::Assign {
                                dst: dst.clone(),
                                src: rhs,
                            },
                        );
                        return Rval::new(Some(id), origin, RvalKind::Var(dst));
                    }
                    return rhs;
                }
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            AstNodeKind::FormatString | AstNodeKind::FormatInterpolation => {
                let kids = self.ast.child_ids(id).to_vec();
                // The fixed texts too: a source or a sink can be one of them.
                let parts = kids
                    .into_iter()
                    .map(|k| self.lower_expr(k, false))
                    .collect();
                Rval::new(Some(id), origin, RvalKind::Format(parts))
            }
            AstNodeKind::Container => {
                let kids = self.ast.child_ids(id).to_vec();
                let parts: Vec<Rval> = kids
                    .into_iter()
                    .map(|k| self.lower_expr(k, false))
                    .collect();
                // A key may have no hash, and `*a` nothing to iterate over.
                let is_checked = matches!(
                    node.detail,
                    AstNodeDetail::Container(
                        ContainerKind::Set
                            | ContainerKind::Pair
                            | ContainerKind::ListSplat
                            | ContainerKind::DictSplat
                    )
                );
                if is_checked && !matches!(parts.first().map(|p| &p.kind), Some(RvalKind::Literal))
                {
                    self.may_raise();
                }
                Rval::new(Some(id), origin, RvalKind::Container(parts))
            }
            AstNodeKind::Comprehension => self.lower_comprehension(id, origin),
            AstNodeKind::Lambda => {
                let around = self.scope_for_functions();
                self.resolver.lambda_scopes.insert(id, around);
                self.create_inner_function(id, runs_when_consumed(self.ast, id))
            }
            AstNodeKind::Opaque(code) => {
                let kids = self.ast.child_ids(id).to_vec();
                let inputs: Vec<Rval> = kids
                    .into_iter()
                    .map(|k| self.lower_expr(k, false))
                    .collect();
                let t = self.fresh_temp();
                self.push_instr(
                    Some(id),
                    origin,
                    false,
                    false,
                    IlInstrKind::Opaque {
                        code,
                        inputs,
                        dst: Some(Lval::temp(t, Some(id), origin)),
                    },
                );
                Rval::new(
                    Some(id),
                    origin,
                    RvalKind::Var(Lval::temp(t, Some(id), origin)),
                )
            }
            _ => {
                let kids = self.ast.child_ids(id).to_vec();
                let inputs: Vec<Rval> = kids
                    .into_iter()
                    .map(|k| self.lower_expr(k, false))
                    .collect();
                self.emit_opaque_expr(
                    id,
                    origin,
                    IncompleteCode::UnsupportedLanguageConstruct,
                    inputs,
                )
            }
        }
    }

    fn emit_opaque_expr(
        &mut self,
        id: AstNodeId,
        origin: OriginSpan,
        code: IncompleteCode,
        inputs: Vec<Rval>,
    ) -> Rval {
        self.incomplete.push(IncompleteSiteKey::new(
            self.file_id,
            origin.range,
            code,
            None,
        ));
        let t = self.fresh_temp();
        self.push_instr(
            Some(id),
            origin,
            false,
            false,
            IlInstrKind::Opaque {
                code,
                inputs,
                dst: Some(Lval::temp(t, Some(id), origin)),
            },
        );
        Rval::new(
            Some(id),
            origin,
            RvalKind::Var(Lval::temp(t, Some(id), origin)),
        )
    }

    /// Lowers Python list/set/dict comprehensions and generator expressions in Python
    /// execution order: evaluate `for_in_clause` iterables in enclosing scope, bind target(s)
    /// in a fresh comprehension scope, branch on any `if_clause`, and evaluate only the
    /// element / key+value body expression(s) into the resulting container temp.
    fn lower_comprehension(&mut self, comp_id: AstNodeId, origin: OriginSpan) -> Rval {
        let kids = self.ast.child_ids(comp_id).to_vec();
        let mut body_nodes = Vec::new();
        let mut clauses = Vec::new();
        for k in kids {
            let knode = self.ast.node(k);
            if knode.kind == AstNodeKind::Comprehension
                && matches!(
                    knode.detail,
                    AstNodeDetail::Clause(ClauseKind::ForIn | ClauseKind::IfFilter)
                )
            {
                clauses.push(k);
            } else {
                body_nodes.push(k);
            }
        }

        let saved_scope = self.scope;
        let comp_scope = self.resolver.push_scope(Some(saved_scope), false, None);
        let result_tmp = self.fresh_temp();
        let result_lval = Lval::temp(result_tmp, Some(comp_id), origin);
        // Initialize result conservatively to empty container/literal before conditional body.
        self.push_instr(
            Some(comp_id),
            origin,
            false,
            true,
            IlInstrKind::Assign {
                dst: result_lval.clone(),
                src: Rval::new(Some(comp_id), origin, RvalKind::Literal),
            },
        );

        let join_bb = self.new_block();
        let body_bb = self.new_block();
        self.terminate(Terminator::Goto(body_bb));
        self.switch_to(body_bb);

        for clause in clauses {
            let cdetail = self.ast.node(clause).detail;
            let ckids = self.ast.child_ids(clause).to_vec();
            match cdetail {
                AstNodeDetail::Clause(ClauseKind::ForIn) if ckids.len() >= 2 => {
                    let target = ckids[0];
                    let iter_node = ckids[1];
                    // Evaluate iterable in the currently active scope before binding target.
                    let iter_rv = self.lower_expr(iter_node, false);
                    self.scope = comp_scope;
                    self.resolver.collect_target_idents(comp_scope, target);
                    self.assign_target(target, iter_rv, clause, self.ast.origin_span(clause));
                }
                AstNodeDetail::Clause(ClauseKind::IfFilter) if !ckids.is_empty() => {
                    let cond = self.lower_expr(ckids[0], false);
                    let then_bb = self.new_block();
                    self.terminate(Terminator::Branch {
                        cond: Box::new(cond),
                        then_bb,
                        else_bb: join_bb,
                    });
                    self.switch_to(then_bb);
                }
                _ => {}
            }
        }

        let body_rvs: Vec<Rval> = body_nodes
            .into_iter()
            .map(|k| self.lower_expr(k, false))
            .collect();
        self.push_instr(
            Some(comp_id),
            origin,
            false,
            true,
            IlInstrKind::Assign {
                dst: result_lval.clone(),
                src: Rval::new(Some(comp_id), origin, RvalKind::Container(body_rvs)),
            },
        );
        if !self.terminated {
            self.terminate(Terminator::Goto(join_bb));
        }

        self.scope = saved_scope;
        self.switch_to(join_bb);
        Rval::new(Some(comp_id), origin, RvalKind::Var(result_lval))
    }

    /// What imports say about `a.b` in the callee `a.b.f`; nothing if none binds `a`.
    fn imported_receiver(&self, callee: AstNodeId) -> Option<ImportedReceiver> {
        let &object = self.ast.child_ids(callee).first()?;
        if self.ast.names.is_module(object) {
            return Some(ImportedReceiver::Module);
        }
        let mut first = object;
        while let (AstNodeKind::Attribute, &[base, ..]) =
            (self.ast.node(first).kind, self.ast.child_ids(first))
        {
            first = base;
        }
        let is_imported = self.ast.names.of(first).any(|name| name.certain);
        is_imported.then_some(ImportedReceiver::ModuleOrObject)
    }

    fn lower_call(&mut self, call_id: AstNodeId, as_stmt_step: bool) -> Rval {
        let origin = self.ast.origin_span(call_id);
        let kids = self.ast.child_ids(call_id).to_vec();
        if kids.is_empty() {
            return Rval::new(Some(call_id), origin, RvalKind::Literal);
        }

        let callee_node = kids[0];
        let callee_kind = self.ast.node(callee_node).kind;
        let callee_origin = self.ast.origin_span(callee_node);

        let (callee, receiver) = match callee_kind {
            AstNodeKind::Identifier => {
                let name = self.ast.node_text(callee_node).to_string();
                let _ = self.resolver.resolve_name(self.scope, callee_node);
                (
                    CallTarget::Direct {
                        name,
                        origin_ast: Some(callee_node),
                        origin: callee_origin,
                    },
                    None,
                )
            }
            AstNodeKind::Attribute => {
                let akids = self.ast.child_ids(callee_node).to_vec();
                if akids.len() >= 2 {
                    let recv = self.lower_expr(akids[0], false);
                    let method_name = self.ast.node_text(akids[1]).to_string();
                    let full_name = if let Some(prefix) = dotted_name(self.ast, akids[0]) {
                        format!("{prefix}.{method_name}")
                    } else {
                        method_name
                    };
                    (
                        CallTarget::Direct {
                            name: full_name,
                            origin_ast: Some(callee_node),
                            origin: callee_origin,
                        },
                        Some(recv),
                    )
                } else {
                    self.incomplete.push(IncompleteSiteKey::new(
                        self.file_id,
                        origin.range,
                        IncompleteCode::DynamicDispatchOrReflection,
                        None,
                    ));
                    let rv = self.lower_expr(callee_node, false);
                    (CallTarget::Dynamic(Box::new(rv)), None)
                }
            }
            _ => {
                self.incomplete.push(IncompleteSiteKey::new(
                    self.file_id,
                    origin.range,
                    IncompleteCode::DynamicDispatchOrReflection,
                    None,
                ));
                let rv = self.lower_expr(callee_node, false);
                (CallTarget::Dynamic(Box::new(rv)), None)
            }
        };

        let mut args = Vec::new();
        let mut kwargs = Vec::new();
        let mut unpacked = false;
        for &arg in &kids[1..] {
            let anode = self.ast.node(arg);
            if anode.kind == AstNodeKind::KeywordArg {
                let kkids = self.ast.child_ids(arg).to_vec();
                if kkids.len() >= 2 {
                    let kname = self.ast.node_text(kkids[0]).to_string();
                    let kval = self.lower_expr(kkids[1], false);
                    kwargs.push((kname, kval));
                }
            } else if anode.kind == AstNodeKind::Container
                && matches!(
                    anode.detail,
                    AstNodeDetail::Container(ContainerKind::ListSplat | ContainerKind::DictSplat)
                )
            {
                if let Some(&inner) = self.ast.child_ids(arg).first() {
                    args.push(self.lower_expr(inner, false));
                    unpacked = true;
                }
            } else {
                args.push(self.lower_expr(arg, false));
            }
        }

        if unpacked {
            let marker = Rval::new(None, origin, RvalKind::Literal);
            kwargs.push((UNPACKED_ARGS_MARKER.to_string(), marker));
        }

        if let Some(name) = surely_imported(self.ast, callee_node) {
            self.full_names
                .insert(callee_node, octo_core::LibraryName::Imported(name.into()));
            if passes_one_value_at_most(self.ast, &args, &kwargs) {
                self.one_value_calls.insert(callee_node);
            }
        }

        let t = self.fresh_temp();
        let instr = self.push_instr(
            Some(call_id),
            origin,
            as_stmt_step,
            false,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(Lval::temp(t, Some(call_id), origin)),
                callee,
                receiver,
                args,
                kwargs,
            })),
        );
        if callee_kind == AstNodeKind::Attribute
            && let Some(receiver) = self.imported_receiver(callee_node)
        {
            self.imported_receivers.insert(instr, receiver);
        }

        Rval::new(
            Some(call_id),
            origin,
            RvalKind::Var(Lval::temp(t, Some(call_id), origin)),
        )
    }
}

/// Whether `target` takes the elements of a value: `a, b`, `[a, b]` or `*a`. As they are not told
/// apart, each part of it gets the whole value.
pub(crate) fn is_unpacked(ast: &NormalizedAst, target: AstNodeId) -> bool {
    use ContainerKind::{List, Tuple};
    let node = ast.node(target);
    node.kind == AstNodeKind::Parameter
        || matches!(node.detail, AstNodeDetail::Container(Tuple | List))
}

/// Whether `id` is the type in `a: int`.
pub(crate) fn is_annotation(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other)
}

/// The targets of an assignment from left to right, each with the assignment it is in, and the
/// value. `a = b = x` is an assignment of `b = x`, and `a: int` has no value.
pub(crate) fn assignment_parts(
    ast: &NormalizedAst,
    mut stmt: AstNodeId,
) -> (Vec<(AstNodeId, AstNodeId)>, Option<AstNodeId>) {
    let mut targets = Vec::new();
    loop {
        let &[target, .., last] = ast.child_ids(stmt) else {
            return (targets, None);
        };
        targets.push((stmt, target));
        if ast.node(last).kind != AstNodeKind::Assign {
            return (targets, (!is_annotation(ast, last)).then_some(last));
        }
        stmt = last;
    }
}

/// Whether an exception is expected from working out `value`. A name that is not a variable of a
/// function may not exist.
fn can_raise(value: &Rval) -> bool {
    match &value.kind {
        RvalKind::Literal => false,
        RvalKind::Var(lval) => !lval.offsets.is_empty() || matches!(lval.base, VarBase::Global(_)),
        RvalKind::Container(parts) | RvalKind::Results(parts) => parts.iter().any(can_raise),
        RvalKind::Unary(_) | RvalKind::Binary(..) | RvalKind::Format(_) => true,
    }
}

/// The full name that `callee` stands for, if by the imports it can be nothing else: `a.b.f` for
/// `b.f` after `from a import b`. The names of identifiers are recorded, and what is read from one
/// has its name and the attribute.
pub(crate) fn surely_imported(ast: &NormalizedAst, callee: AstNodeId) -> Option<String> {
    if let (AstNodeKind::Attribute, &[object, attribute]) =
        (ast.node(callee).kind, ast.child_ids(callee))
    {
        let object = surely_imported(ast, object)?;
        // Sized to fit: the name is kept without what a `format!` would leave over.
        return Some([&object, ".", ast.node_text(attribute)].concat());
    }
    // One import may give several names: where a module of the project passes it on.
    let mut names = ast.names.of(callee);
    let (Some(name), None) = (names.next(), names.next()) else {
        return None;
    };
    ast.names.is_sure(callee).then(|| ast.names.text(name.name))
}

fn dotted_name(ast: &NormalizedAst, id: AstNodeId) -> Option<String> {
    match ast.node(id).kind {
        AstNodeKind::Identifier => Some(ast.node_text(id).to_string()),
        AstNodeKind::Attribute => {
            let kids = ast.child_ids(id);
            if kids.len() >= 2 {
                let prefix = dotted_name(ast, kids[0])?;
                let attr = ast.node_text(kids[1]);
                Some(format!("{prefix}.{attr}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Computes backward temporary liveness (`live_out`) bitsets for every basic block.
pub(crate) fn compute_temp_liveness(
    blocks: &[BasicBlock],
    edges: &[(BasicBlockId, BasicBlockId, EdgeKind)],
    temp_count: u32,
    indexes: &FxHashMap<AstNodeId, Vec<Rval>>,
) -> (usize, Vec<u64>) {
    let n = blocks.len();
    let words = (temp_count as usize).div_ceil(64);
    if words == 0 {
        return (0, Vec::new());
    }

    let mut uses = vec![vec![0u64; words]; n];
    let mut defs = vec![vec![0u64; words]; n];

    for (bi, bb) in blocks.iter().enumerate() {
        for instr in &bb.instrs {
            match &instr.kind {
                IlInstrKind::Assign { dst, src } => {
                    record_rval_temps(src, &defs[bi], &mut uses[bi]);
                    // Field/index write reads the base temp BEFORE defining (overwriting) it.
                    if !dst.offsets.is_empty()
                        && let VarBase::Temp(t) = dst.base
                    {
                        record_temp_use(t, &defs[bi], &mut uses[bi]);
                    }
                    if let VarBase::Temp(t) = dst.base {
                        set_bit(&mut defs[bi], t.0 as usize);
                    }
                }
                IlInstrKind::Call(call) => {
                    if let CallTarget::Dynamic(rv) = &call.callee {
                        record_rval_temps(rv, &defs[bi], &mut uses[bi]);
                    }
                    if let Some(rv) = &call.receiver {
                        record_rval_temps(rv, &defs[bi], &mut uses[bi]);
                    }
                    for a in &call.args {
                        record_rval_temps(a, &defs[bi], &mut uses[bi]);
                    }
                    for (_, v) in &call.kwargs {
                        record_rval_temps(v, &defs[bi], &mut uses[bi]);
                    }
                    if let Some(d) = &call.dst
                        && let VarBase::Temp(t) = d.base
                    {
                        set_bit(&mut defs[bi], t.0 as usize);
                    }
                }
                IlInstrKind::Opaque { inputs, dst, .. } => {
                    for inp in inputs {
                        record_rval_temps(inp, &defs[bi], &mut uses[bi]);
                    }
                    if let Some(d) = dst
                        && let VarBase::Temp(t) = d.base
                    {
                        set_bit(&mut defs[bi], t.0 as usize);
                    }
                }
            }
        }
        match &bb.terminator {
            Terminator::Branch { cond, .. } => record_rval_temps(cond, &defs[bi], &mut uses[bi]),
            Terminator::Return(Some(rv)) | Terminator::Throw(Some(rv)) => {
                record_rval_temps(rv, &defs[bi], &mut uses[bi]);
            }
            _ => {}
        }
    }

    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(from, to, _) in edges {
        succs[from.0 as usize].push(to.0 as usize);
    }

    let mut live_in = vec![vec![0u64; words]; n];
    let mut live_out = vec![vec![0u64; words]; n];
    let mut changed = true;

    while changed {
        changed = false;
        for bi in (0..n).rev() {
            for &succ in &succs[bi] {
                for w in 0..words {
                    let next = live_out[bi][w] | live_in[succ][w];
                    if next != live_out[bi][w] {
                        live_out[bi][w] = next;
                        changed = true;
                    }
                }
            }
            for w in 0..words {
                let next_in = uses[bi][w] | (live_out[bi][w] & !defs[bi][w]);
                if next_in != live_in[bi][w] {
                    live_in[bi][w] = next_in;
                    changed = true;
                }
            }
        }
    }

    // A sink can read an index long after the instruction that computed it.
    for index in indexes.values().flatten() {
        index.for_each_var(&mut |_, place| {
            if let VarBase::Temp(t) = place.base {
                for live in &mut live_out {
                    set_bit(live, t.0 as usize);
                }
            }
        });
    }
    (words, live_out.into_iter().flatten().collect())
}

#[inline]
fn set_bit(bits: &mut [u64], idx: usize) {
    bits[idx / 64] |= 1u64 << (idx % 64);
}

#[inline]
fn get_bit(bits: &[u64], idx: usize) -> bool {
    (bits[idx / 64] & (1u64 << (idx % 64))) != 0
}

#[inline]
fn record_temp_use(t: TempId, defs: &[u64], uses: &mut [u64]) {
    let idx = t.0 as usize;
    if !get_bit(defs, idx) {
        set_bit(uses, idx);
    }
}

fn record_rval_temps(rv: &Rval, defs: &[u64], uses: &mut [u64]) {
    match &rv.kind {
        RvalKind::Var(lval) => {
            if let VarBase::Temp(t) = lval.base {
                record_temp_use(t, defs, uses);
            }
        }
        RvalKind::Literal => {}
        RvalKind::Unary(inner) => record_rval_temps(inner, defs, uses),
        RvalKind::Binary(l, r) => {
            record_rval_temps(l, defs, uses);
            record_rval_temps(r, defs, uses);
        }
        RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
            for item in items {
                record_rval_temps(item, defs, uses);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use octo_core::ByteSpan;

    #[test]
    fn compute_temp_liveness_marks_field_write_base_temp_live_out() {
        let origin = OriginSpan::direct(FileId(0), ByteSpan::new(0, 1));
        let t0 = TempId(0);
        // Block 0 defines t0; Block 1 performs `t0.body = "safe"`.
        let blocks = vec![
            BasicBlock {
                id: BasicBlockId(0),
                instrs: vec![IlInstr {
                    id: IlNodeId(0),
                    origin_ast: None,
                    origin,
                    is_statement_step: false,
                    is_synthetic: true,
                    kind: IlInstrKind::Assign {
                        dst: Lval::temp(t0, None, origin),
                        src: Rval::new(None, origin, RvalKind::Literal),
                    },
                }],
                terminator: Terminator::Goto(BasicBlockId(1)),
            },
            BasicBlock {
                id: BasicBlockId(1),
                instrs: vec![IlInstr {
                    id: IlNodeId(1),
                    origin_ast: None,
                    origin,
                    is_statement_step: false,
                    is_synthetic: false,
                    kind: IlInstrKind::Assign {
                        dst: Lval {
                            base: VarBase::Temp(t0),
                            offsets: vec![LvalOffset::Field("body".to_string())],
                            origin_ast: None,
                            origin,
                        },
                        src: Rval::new(None, origin, RvalKind::Literal),
                    },
                }],
                terminator: Terminator::Return(None),
            },
        ];
        let edges = vec![(BasicBlockId(0), BasicBlockId(1), EdgeKind::Normal)];
        let (words, live_out) = compute_temp_liveness(&blocks, &edges, 1, &Default::default());
        assert_eq!(words, 1);
        assert_eq!(live_out[0] & 1, 1, "t0 must be live-out of block 0");
        assert_eq!(live_out[1] & 1, 0, "t0 must not be live-out of block 1");
    }
}
