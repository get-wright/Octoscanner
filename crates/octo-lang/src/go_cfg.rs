//! Go `FileSymbols` side-table overlay and `NormalizedAst -> FunctionCfg` lowering
//! (Public IR Seam #2 per ADR 0004).
//!
//! Models Go block scoping, short var decls (`:=`), `var` specs, reassignments,
//! multi-return assignments, blank identifier `_`, local `&x` / `*p` aliasing,
//! `if` init statements, `switch`/`type switch` (no implicit fallthrough; explicit
//! `fallthrough`), `select`, `for` (3-clause, condition, infinite, `range`), labeled
//! `break`/`continue`, `goto`, `defer` (eager arg evaluation + LIFO cleanup blocks
//! before return/exit), `AmbiguousCallOrCast`, and `Opaque` nodes (emitting
//! `PrecisionTierGap` on unmodeled concurrency/closure constructs).

use crate::chain::{names_in, passes_one_value_at_most, subtree, unfollowed_index};
use crate::go_lower::is_other_or_punctuated_type;
use crate::go_pointers::{Pointee, Pointers, PointsTo};
use crate::nesting::owner;
use crate::python_cfg::compute_temp_liveness;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, BasicBlock, BasicBlockId, ByteSpan, CallInstr,
    CallTarget, CallableId, ClauseKind, ContainerKind, EdgeKind, FileCfgs, FileId, FileSymbols,
    FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey, JumpKind, Lval,
    LvalOffset, Nesting, NormalizedAst, OriginSpan, PACK_MARKER, Rval, RvalKind, ScopeId,
    ScopeInfo, SecondNames, SymbolId, SymbolInfo, TempId, Terminator, VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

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
    let mut resolver = SymbolResolver::new(ast);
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

/// A function literal that is lowered after the function around it.
struct NestedLiteral {
    node: AstNodeId,
    scope: ScopeId,
    /// What the pointers it uses may point to.
    pointers: Pointers,
}

fn lower_discovered_lambdas<'a>(
    ctx: &mut LoweringCtx<'a>,
    mut queue: Vec<NestedLiteral>,
    resolver: &mut SymbolResolver<'a>,
) {
    while !queue.is_empty() {
        let batch = std::mem::take(&mut queue);
        for literal in batch {
            let callable = CallableId(ctx.next_callable);
            ctx.next_callable += 1;
            let cfg = lower_func_literal(ctx, callable, literal, resolver, &mut queue);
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
    nested_lambdas: &mut Vec<NestedLiteral>,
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
        collect_go_params(ast, rn, fn_scope, resolver, &mut param_syms);
    }
    if let Some(pn) = params_node {
        collect_go_params(ast, pn, fn_scope, resolver, &mut param_syms);
    }
    // Named return values live in the function scope as locals in Go.
    let named_results = result_node
        .map(|node| collect_named_results(ast, node, fn_scope, resolver))
        .unwrap_or_default();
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
    literal: NestedLiteral,
    resolver: &mut SymbolResolver<'a>,
    nested_lambdas: &mut Vec<NestedLiteral>,
) -> FunctionCfg {
    let ast = ctx.ast;
    let file_id = ctx.file_id;
    let around = resolver.current;
    let fn_scope = resolver.push_scope(Some(literal.scope), false, Some(callable));
    let kids = ast.child_ids(literal.node);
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
        collect_go_params(ast, pn, fn_scope, resolver, &mut param_syms);
    }
    let named_results = result_node
        .map(|node| collect_named_results(ast, node, fn_scope, resolver))
        .unwrap_or_default();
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
            node: literal.node,
            params: param_syms,
        },
        ast,
        file_id,
        resolver,
    );
    builder.named_results = named_results;
    builder.pointers = literal.pointers;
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
/// - If `N == 1`, it's an unnamed typed parameter, which gets a placeholder `SymbolId` so
///   positional parameter indices stay 1-to-1 with call arguments.
fn collect_go_params(
    ast: &NormalizedAst,
    params_node: AstNodeId,
    scope: ScopeId,
    resolver: &mut SymbolResolver<'_>,
    out: &mut Vec<SymbolId>,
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
            out.push(resolver.define_anonymous_param(scope, child));
            continue;
        }
        let (names, param_type) = pkids.split_at(pkids.len() - 1);
        let type_text = ast.node_text(param_type[0]);
        let is_reference = ["*", "[]", "map["]
            .iter()
            .any(|start| type_text.starts_with(start));
        for &name_node in names {
            if ast.node(name_node).kind == AstNodeKind::Identifier {
                if ast.node_text(name_node) == "_" {
                    out.push(resolver.define_anonymous_param(scope, name_node));
                } else {
                    let sym = resolver.define_local(scope, name_node);
                    out.push(sym);
                    if is_reference {
                        resolver.reference_params.insert(sym);
                    }
                }
            }
        }
    }
}

/// The variables of the result list `results`, in order. Empty if the results have no names.
fn collect_named_results(
    ast: &NormalizedAst,
    results: AstNodeId,
    scope: ScopeId,
    resolver: &mut SymbolResolver<'_>,
) -> Vec<SymbolId> {
    let mut named = Vec::new();
    let has_name = |&result: &AstNodeId| ast.child_ids(result).len() > 1;
    if ast.child_ids(results).iter().any(has_name) {
        collect_go_params(ast, results, scope, resolver, &mut named);
    }
    named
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
    /// See [`only_dot_import`](crate::go_index::only_dot_import).
    dot_import: Option<String>,
    /// Names that stand for variables of a function literal or a loop whose scopes do not exist yet.
    hidden: FxHashSet<AstNodeId>,
    /// The parameters whose type is a pointer, slice or map.
    reference_params: FxHashSet<SymbolId>,
}

impl<'a> SymbolResolver<'a> {
    fn new(ast: &'a NormalizedAst) -> Self {
        Self {
            ast,
            symbols: FileSymbols::default(),
            locals: Vec::new(),
            current: ScopeId(0),
            pkg_scope: ScopeId(0),
            imports: crate::go_index::named_imports(ast),
            dot_import: crate::go_index::only_dot_import(ast),
            hidden: FxHashSet::default(),
            reference_params: FxHashSet::default(),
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

    fn define_local(&mut self, scope: ScopeId, node: AstNodeId) -> SymbolId {
        let name = self.ast.node_text(node).to_string();
        if let Some(&(existing, _)) = self.locals[scope.0 as usize].get(&name) {
            self.symbols.node_symbols.insert(node, existing);
            return existing;
        }
        let is_global = scope == self.pkg_scope;
        let id = SymbolId(self.symbols.symbols.len() as u32);
        self.symbols.symbols.push(SymbolInfo {
            name: name.clone(),
            scope,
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
            name: "_".to_string(),
            scope,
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

    /// The names in `nodes`, which follow each other in the current scope, that stand for variables
    /// declared there.
    fn own_names(&self, nodes: &[AstNodeId]) -> FxHashSet<AstNodeId> {
        let mut names = OwnNames {
            resolver: self,
            declared: Vec::new(),
            is_inner: false,
            own: FxHashSet::default(),
        };
        for &id in nodes {
            names.add(id);
        }
        names.own
    }

    /// Whether a `:=` at `name` uses a variable again, as [`Self::define_local`] does.
    fn is_in_current_scope(&self, name: AstNodeId) -> bool {
        let locals = &self.locals[self.current.0 as usize];
        locals.contains_key(self.ast.node_text(name))
    }

    /// The variable that the identifier `node` names in the current scope.
    fn lookup(&self, node: AstNodeId) -> Option<(SymbolId, bool)> {
        if self.hidden.contains(&node) {
            return None;
        }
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
        let sym = self.define_local(scope, node);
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
                        self.define_local(pkg_scope, id);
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
                    self.define_local(scope, lhs);
                }
            }
            AstNodeKind::Container => {
                let kids = self.ast.child_ids(lhs).to_vec();
                for k in kids {
                    if self.ast.node(k).kind == AstNodeKind::Identifier
                        && self.ast.node_text(k) != "_"
                    {
                        self.define_local(scope, k);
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

/// What a value is assigned to, evaluated before the value is.
enum Target {
    /// A variable, which `:=` declares only after the value.
    Name(AstNodeId),
    /// `levels` is how many pointers it goes through that are not known to point to a certain
    /// variable: two for `**p` and `(*p).v`. If there are any, the place is that of the first, and
    /// `others` are the variables that it possibly is, each with the levels that remain.
    Place {
        place: Option<Lval>,
        levels: usize,
        others: Vec<(VarBase, usize)>,
        /// Whether the place surely is the one variable in `others`.
        is_only: bool,
    },
}

impl Target {
    /// The variables that are assigned as a whole through a pointer to them.
    fn moved_pointers(&self) -> Vec<SymbolId> {
        let Self::Place {
            place,
            levels,
            others,
            ..
        } = self
        else {
            return Vec::new();
        };
        let Some(place) = place.as_ref().filter(|place| place.offsets.is_empty()) else {
            return Vec::new();
        };
        let bases = others.iter().copied().chain([(place.base, *levels)]);
        let pointers = bases.filter_map(|(var, levels)| match var {
            VarBase::Local(pointer) if levels == 0 => Some(pointer),
            _ => None,
        });
        pointers.collect()
    }
}

/// Where a value is in the code.
type Position = (Option<AstNodeId>, OriginSpan);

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
    /// What each pointer points to at the current place, and at the start of the blocks to come.
    pointers: Pointers,
    pointers_at: FxHashMap<BasicBlockId, Pointers>,
    /// The expressions `&x` that reads of a pointer go back to. Kept as in
    /// [`FunctionCfg::chain_bases`] and [`FunctionCfg::changed_since_base`].
    addresses: FxHashMap<AstNodeId, (AstNodeId, ByteSpan)>,
    changed_since_address: FxHashSet<AstNodeId>,
    /// The reads of known pointers so far, with what each pointed to.
    pointer_reads: Vec<(AstNodeId, Pointee)>,
    /// The start of the last `goto` to each label.
    last_gotos: FxHashMap<&'a str, u32>,
    /// The names whose address some code in the function takes.
    addressed: FxHashSet<&'a str>,
    /// The last instruction that may have written to each variable, and the last call, which may
    /// have written to what other functions use as well.
    last_writes: FxHashMap<VarBase, IlNodeId>,
    last_call: Option<IlNodeId>,
    /// See [`FunctionCfg::second_names`].
    second_names: FxHashMap<IlNodeId, SecondNames>,
    /// See [`FunctionCfg::pointees`].
    pointees: FxHashMap<IlNodeId, SecondNames>,
    /// See [`FunctionCfg::address_args`].
    address_args: FxHashSet<AstNodeId>,
    /// What becomes [`FunctionCfg::full_names`].
    full_names: BTreeMap<AstNodeId, octo_core::LibraryName>,
    /// What becomes [`FunctionCfg::one_value_calls`].
    one_value_calls: FxHashSet<AstNodeId>,
    /// The variables that the function literals so far use.
    captured: BTreeSet<SymbolId>,
    /// What each captured pointer may point to in every literal so far that uses it.
    targets_in_literals: BTreeMap<SymbolId, BTreeSet<VarBase>>,
    /// Pointers that a literal assigns, each with what it then may point to.
    assigned_in_literals: BTreeMap<SymbolId, BTreeSet<VarBase>>,
    /// What the [hidden](SymbolResolver::hidden) names may point to. Those with the same text count as
    /// one.
    hidden_pointers: FxHashMap<&'a str, BTreeSet<VarBase>>,
    /// A pointer that a literal captures, and what it points to.
    unfollowed: BTreeMap<VarBase, ByteSpan>,
    nested_lambdas: Vec<NestedLiteral>,
    /// Named result variables, returned by a bare `return`.
    named_results: Vec<SymbolId>,
    written_through: BTreeSet<SymbolId>,
    written_deeper: BTreeSet<SymbolId>,
    unreached: Vec<ByteSpan>,
    /// What becomes [`FunctionCfg::indexes`].
    indexes: FxHashMap<AstNodeId, Vec<Rval>>,
    /// What becomes [`FunctionCfg::staged`].
    staged: FxHashSet<TempId>,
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
            pointers: Pointers::default(),
            pointers_at: FxHashMap::default(),
            addresses: FxHashMap::default(),
            changed_since_address: FxHashSet::default(),
            pointer_reads: Vec::new(),
            last_gotos: last_gotos(ast, header.node),
            addressed: addressed_names(ast, header.node),
            last_writes: FxHashMap::default(),
            last_call: None,
            second_names: FxHashMap::default(),
            pointees: FxHashMap::default(),
            address_args: FxHashSet::default(),
            full_names: BTreeMap::new(),
            one_value_calls: FxHashSet::default(),
            captured: BTreeSet::new(),
            targets_in_literals: BTreeMap::new(),
            assigned_in_literals: BTreeMap::new(),
            hidden_pointers: FxHashMap::default(),
            unfollowed: Default::default(),
            nested_lambdas: Vec::new(),
            named_results: Vec::new(),
            written_through: Default::default(),
            written_deeper: Default::default(),
            unreached: Vec::new(),
            indexes: Default::default(),
            staged: Default::default(),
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
        self.pointers = self.pointers_at.remove(&bb).unwrap_or_default();
    }

    /// Starts lowering `bb`, the block of the statement `label`.
    fn switch_to_label(&mut self, bb: BasicBlockId, label: AstNodeId) {
        self.switch_to(bb);
        let repeated = self.repeated_from(label);
        if repeated.is_empty() {
            return;
        }
        let mut pointers = std::mem::take(&mut self.pointers);
        // A jump to a later label in between also leads here.
        for name in repeated.iter().flat_map(|&id| self.labels_of(id)) {
            let bb = self.labels.get(name);
            if let Some(others) = bb.and_then(|bb| self.pointers_at.get(bb)) {
                pointers = pointers.joined(others.clone());
            }
        }
        self.pointers = pointers.doubted();
        let nodes = repeated.iter().flat_map(|&id| subtree(self.ast, id));
        let nodes: Vec<_> = nodes.collect();
        self.hide_own_names(&repeated);
        self.add_assigned_by(&nodes);
        self.resolver.hidden.clear();
    }

    /// The statements that may run again after a `goto` back to `label`: from there to the last one
    /// of the same block that jumps to one of them. A `goto` cannot jump into another block.
    fn repeated_from(&self, label: AstNodeId) -> Vec<AstNodeId> {
        // One statement may have several labels.
        let mut first = label;
        while let Some(outer) = self.ast.node(first).parent
            && self.ast.node(outer).kind == AstNodeKind::LabeledStmt
        {
            first = outer;
        }
        let block = self.ast.node(first).parent;
        let statements = block.map_or(&[][..], |block| self.ast.child_ids(block));
        let from_label = statements.iter().skip_while(|&&id| id != first);
        let last_jump = |id| {
            let names = self.labels_of(id).into_iter();
            names
                .filter_map(|name| self.last_gotos.get(name).copied())
                .max()
        };
        let mut end = last_jump(first).unwrap_or_default();
        let mut repeated = Vec::new();
        for &id in from_label {
            if self.ast.node(id).span.start > end {
                break;
            }
            end = last_jump(id).unwrap_or_default().max(end);
            repeated.push(id);
        }
        repeated
    }

    fn labels_of(&self, mut id: AstNodeId) -> Vec<&'a str> {
        let mut labels = Vec::new();
        while self.ast.node(id).kind == AstNodeKind::LabeledStmt
            && let &[label, ref labeled @ ..] = self.ast.child_ids(id)
        {
            labels.push(self.ast.node_text(label));
            let Some(&inner) = labeled.first() else {
                break;
            };
            id = inner;
        }
        labels
    }

    /// Starts lowering `bb`, the start of a loop that repeats `parts`.
    fn switch_to_loop(&mut self, bb: BasicBlockId, parts: &[AstNodeId]) {
        self.switch_to(bb);
        let nodes: Vec<_> = parts.iter().flat_map(|&id| subtree(self.ast, id)).collect();
        self.hide_own_names(parts);
        let certain = self.pointers.certain();
        let moved = certain.filter(|&pointer| self.may_move_unseen(pointer));
        let moved = moved.collect();
        self.pointers = std::mem::take(&mut self.pointers).doubted_of(&moved);
        self.add_assigned_by(&nodes);
        self.resolver.hidden.clear();
    }

    /// Follows that `id`, whose code is not followed, may have assigned pointers.
    fn doubt_assigned_in(&mut self, id: AstNodeId) {
        let nodes = subtree(self.ast, id);
        self.hide_own_names(&[id]);
        self.update_pointers();
        self.add_assigned_by(&nodes);
        self.resolver.hidden.clear();
    }

    /// Whether something may move `pointer` without naming it: other code has its address, or uses it
    /// as well.
    fn may_move_unseen(&self, pointer: SymbolId) -> bool {
        let name = &self.resolver.symbols.symbol(pointer).name;
        self.addressed.contains(name.as_str()) || self.is_shared(VarBase::Local(pointer))
    }

    /// Hides the names that stand for variables declared in `parts`.
    fn hide_own_names(&mut self, parts: &[AstNodeId]) {
        self.resolver.hidden = self.resolver.own_names(parts);
        self.hidden_pointers.clear();
    }

    /// Follows what the hidden names among `nodes` may point to.
    fn follow_hidden(&mut self, nodes: &[AstNodeId]) {
        let mut is_growing = true;
        while is_growing {
            is_growing = false;
            for &node in nodes {
                for (target, vars) in self.assigned_by(node) {
                    if self.resolver.hidden.contains(&target) {
                        let name = self.ast.node_text(target);
                        let known = self.hidden_pointers.entry(name).or_default();
                        is_growing |= !vars.is_subset(known);
                        known.extend(vars);
                    }
                }
            }
        }
    }

    /// Follows that `nodes`, which come later, may have run already: the pointers that they assign
    /// may point to what they get there.
    fn add_assigned_by(&mut self, nodes: &[AstNodeId]) {
        let mut count = None;
        // In `p = q; q = &y`, `p` gets `&y` one turn later than `q`.
        while count != Some(self.pointers.possible().count()) {
            count = Some(self.pointers.possible().count());
            self.follow_hidden(nodes);
            for &node in nodes {
                for (pointer, vars) in self.pointers_assigned_by(node) {
                    self.pointers.set_possible(pointer, vars);
                }
            }
        }
    }

    /// Follows that a read of a pointer in a loop also sees what a later part of the loop writes,
    /// unless each turn takes the address again. The loop started with the instruction `first` and
    /// the pointer read number `read`.
    fn leave_loop(&mut self, first: IlNodeId, read: usize) {
        for &(id, pointee) in &self.pointer_reads[read..] {
            if pointee.evaluated < first && self.is_changed_since(first, pointee.var) {
                self.changed_since_address.insert(id);
            }
        }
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
        self.leave_pointers(to, self.pointers.clone());
    }

    /// Follows that `bb` can start with what `pointers` tells.
    fn leave_pointers(&mut self, bb: BasicBlockId, pointers: Pointers) {
        let pointers = match self.pointers_at.remove(&bb) {
            Some(others) => {
                let mut joined = others.joined(pointers);
                let movable = joined
                    .certain()
                    .filter(|&pointer| self.may_move_unseen(pointer));
                for pointer in movable.collect::<Vec<_>>() {
                    joined.doubt_unless_known(pointer);
                }
                joined
            }
            None => pointers,
        };
        self.pointers_at.insert(bb, pointers);
    }

    fn terminate_goto(&mut self, target: BasicBlockId, kind: EdgeKind) {
        if self.terminated {
            return;
        }
        self.update_pointers();
        let from = self.current_bb;
        self.blocks[from.0 as usize].terminator = Terminator::Goto(target);
        self.add_edge(from, target, kind);
        self.terminated = true;
    }

    fn terminate_branch(&mut self, cond: Rval, then_bb: BasicBlockId, else_bb: BasicBlockId) {
        if self.terminated {
            return;
        }
        self.update_pointers();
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
        for pointer in self.shared_pointers() {
            self.update_pointer(pointer);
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

    /// Adds an instruction. A call may write through the pointers that it gets, or that function
    /// literals use.
    fn emit(
        &mut self,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
        is_statement_step: bool,
        is_synthetic: bool,
        kind: IlInstrKind,
    ) -> IlNodeId {
        let call = match &kind {
            IlInstrKind::Call(call) => call,
            IlInstrKind::Assign { dst, .. } => {
                let base = dst.base;
                let id = self.push_instr(origin_ast, origin, is_statement_step, is_synthetic, kind);
                self.update_possible(id, &[], Some(base));
                return id;
            }
            IlInstrKind::Opaque { .. } => {
                return self.push_instr(origin_ast, origin, is_statement_step, is_synthetic, kind);
            }
        };
        let [names, pointees] = self.follow_call(call);
        let id = self.push_instr(origin_ast, origin, is_statement_step, is_synthetic, kind);
        for (names, all) in [
            (names, &mut self.second_names),
            (pointees, &mut self.pointees),
        ] {
            if !names.is_empty() {
                let written = names.values().flatten().map(|&other| (other, id));
                self.last_writes.extend(written);
                all.insert(id, names);
            }
        }
        id
    }

    /// The [second names](FunctionCfg::second_names) and the [pointees](FunctionCfg::pointees) of what
    /// `call` gets: what it writes to a variable goes to each pointer that may point there, if the
    /// called code does not add it itself. The pointers among them are uncertain from here on, as the
    /// call may move them.
    fn follow_call(&mut self, call: &CallInstr) -> [SecondNames; 2] {
        let mut written = self.written_by(call);
        let mut pointees = self.pointees_in(call);
        for (&first, targets) in written.iter().chain(&pointees) {
            if let VarBase::Local(pointer) = first {
                self.update_pointer(pointer);
            }
            for &moved in targets {
                if let VarBase::Local(moved) = moved {
                    self.doubt(moved);
                }
            }
        }
        // Only now is it known which pointers have a value of their own.
        let pointers_to = self.pointers_to_each();
        for &var in pointers_to.keys().filter(|&&var| self.is_shared(var)) {
            written.entry(var).or_default();
        }
        for (&first, same) in written.iter_mut().chain(&mut pointees) {
            add_pointers_to(first, same, &pointers_to);
        }
        written.retain(|_, others| !others.is_empty());
        pointees.retain(|_, others| !others.is_empty());
        [written, pointees]
    }

    /// What the code that `call` runs may write to, each with the variables that it then is.
    fn written_by(&self, call: &CallInstr) -> SecondNames {
        // The variables that it may write to, each with other variables that are the same place.
        let mut written = SecondNames::new();
        for arg in call.receiver.iter().chain(&call.args) {
            if let Some(place) = place_of(arg) {
                let targets = self.targets_of_arg(arg, &place);
                written.entry(place.base).or_default().extend(targets);
            }
        }
        for pointer in self.shared_pointers() {
            let pointer = VarBase::Local(pointer);
            let var = self.last_pointed(pointer);
            written.entry(pointer).or_default().insert(var);
        }
        // A literal itself adds what it writes to the targets that it knows.
        for (pointer, var) in self.pointers.possible() {
            let known = self.targets_in_literals.get(&pointer);
            if known.is_some_and(|known| !known.contains(&var)) {
                let pointer = VarBase::Local(pointer);
                written.entry(pointer).or_default().insert(var);
            }
        }
        written
    }

    /// The [pointees](FunctionCfg::pointees) of what the code that `call` runs gets.
    fn pointees_in(&self, call: &CallInstr) -> SecondNames {
        let mut pointees = SecondNames::new();
        for arg in call.receiver.iter().chain(&call.args) {
            let Some(place) = place_of(arg).filter(|place| place.offsets.is_empty()) else {
                continue;
            };
            let mut pointers = self.targets_of_arg(arg, &place);
            if pointers.is_empty() {
                pointers.insert(place.base);
            }
            let targets = pointers.into_iter();
            let targets = targets.flat_map(|pointer| self.pointers.targets(pointer));
            pointees.entry(place.base).or_default().extend(targets);
        }
        pointees
    }

    /// The variables that `arg`, which is lowered as `place`, may point to if it is not known.
    fn targets_of_arg(&self, arg: &Rval, place: &Lval) -> BTreeSet<VarBase> {
        match arg.origin_ast {
            _ if !place.offsets.is_empty() => self.pointers.targets(place.base),
            // A known pointer is lowered as the address of the variable.
            Some(node) if self.known_pointer(node).is_none() => {
                match self.deref_operand(node) {
                    // The callee gets what `p` points to.
                    Some(pointer) if self.possible_targets(node).is_empty() => {
                        self.possible_targets(pointer)
                    }
                    _ => self.possible_targets(node),
                }
            }
            _ => BTreeSet::new(),
        }
    }

    /// For each variable, the pointers that possibly point to it.
    fn pointers_to_each(&self) -> SecondNames {
        let mut pointers_to = SecondNames::new();
        for (pointer, var) in self.pointers.possible() {
            let var = self.last_pointed(var);
            let pointers = pointers_to.entry(var).or_default();
            pointers.insert(VarBase::Local(pointer));
        }
        pointers_to
    }

    /// Adds what was written since the instruction `first` to the part `offsets` of variables to
    /// the pointers that possibly point there. The pointer `written` has it: it was written through
    /// that.
    fn update_possible(
        &mut self,
        first: IlNodeId,
        offsets: &[LvalOffset],
        written: Option<VarBase>,
    ) {
        let pairs = self.pointers.possible();
        let pairs = pairs.filter(|&(pointer, _)| written != Some(VarBase::Local(pointer)));
        let mut pairs: Vec<(SymbolId, VarBase)> = pairs.collect();
        loop {
            let (now, later): (Vec<_>, Vec<_>) = pairs
                .into_iter()
                .partition(|&(_, var)| self.is_changed_since(first, var));
            if now.is_empty() {
                return;
            }
            for (pointer, var) in now {
                let var = self.last_pointed(var);
                self.add_silently(VarBase::Local(pointer), var, offsets);
            }
            pairs = later;
        }
    }

    /// Notes which variables the instruction `id` may write to: a call, all that it gets.
    fn note_writes(&mut self, id: IlNodeId, kind: &IlInstrKind) {
        match kind {
            IlInstrKind::Assign { dst, .. } => {
                self.last_writes.insert(dst.base, id);
            }
            IlInstrKind::Call(call) if matches!(call.callee, CallTarget::Inner { .. }) => {}
            IlInstrKind::Call(_) | IlInstrKind::Opaque { .. } => {
                kind.for_each_read(&mut |_, place| {
                    self.last_writes.insert(place.base, id);
                });
                self.last_call = Some(id);
            }
        }
    }

    /// Whether the instruction `first` or a later one may have written to `var`.
    fn is_written_since(&self, first: IlNodeId, var: VarBase) -> bool {
        let last_call = self.last_call.filter(|_| self.is_shared(var));
        self.last_writes.get(&var).copied().max(last_call) >= Some(first)
    }

    /// Writes what `from` holds at `offsets` to the same place in `to`.
    fn copy_silently(&mut self, to: VarBase, from: VarBase, offsets: &[LvalOffset]) {
        let from = self.silent_place(from, offsets);
        let from = Rval::new(None, from.origin, RvalKind::Var(from));
        self.write_silently(to, offsets, from);
    }

    /// Adds what is in the part `offsets` of `from` to the same part of `to`.
    fn add_silently(&mut self, to: VarBase, from: VarBase, offsets: &[LvalOffset]) {
        let nowhere = self.outside_of_rules();
        let read = |var| {
            let place = self.silent_place(var, offsets);
            Box::new(Rval::new(None, nowhere, RvalKind::Var(place)))
        };
        let both = RvalKind::Binary(read(to), read(from));
        self.write_silently(to, offsets, Rval::new(None, nowhere, both));
    }

    fn write_silently(&mut self, to: VarBase, offsets: &[LvalOffset], value: Rval) {
        if let VarBase::Local(pointer) = to {
            self.doubt(pointer);
        }
        let place = self.silent_place(to, offsets);
        self.assign_silently(place, value);
    }

    fn silent_place(&self, var: VarBase, offsets: &[LvalOffset]) -> Lval {
        Lval {
            offsets: offsets.to_vec(),
            ..whole_var(var, None, self.outside_of_rules())
        }
    }

    /// Adds an assignment that is not in the source code.
    fn assign_silently(&mut self, dst: Lval, src: Rval) {
        let kind = IlInstrKind::Assign { dst, src };
        self.push_instr(None, self.outside_of_rules(), false, true, kind);
    }

    /// The position of an instruction that is not in the source code, which no pattern matches.
    fn outside_of_rules(&self) -> OriginSpan {
        let mut origin = self.ast.origin_span(self.node);
        origin.range.start = origin.range.end;
        origin
    }

    fn push_instr(
        &mut self,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
        is_statement_step: bool,
        is_synthetic: bool,
        kind: IlInstrKind,
    ) -> IlNodeId {
        let id = IlNodeId(self.next_instr);
        self.next_instr += 1;
        self.note_writes(id, &kind);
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
            compute_temp_liveness(&self.blocks, &self.edges, self.next_temp, &self.indexes);
        let returns_unfollowed = self.is_literal();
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
            live_out_words,
            live_out,
            indirect_call_targets: std::collections::BTreeMap::new(),
            full_names: self.full_names,
            one_value_calls: self.one_value_calls,
            chain_bases: self.addresses,
            indexes: self.indexes,
            staged: self.staged,
            changed_since_base: self.changed_since_address,
            second_names: self.second_names,
            pointees: self.pointees,
            address_args: self.address_args,
            whole_args: Default::default(),
            imported_receivers: Default::default(),
            written_through: self.written_through,
            written_deeper: self.written_deeper,
            unfollowed: self.unfollowed,
            nesting: Nesting {
                returns_unfollowed,
                ..Default::default()
            },
            origin_ast: Some(self.node),
            unreached: self.unreached,
        }
    }

    /// The parts of a list such as `a, b`, or `node` itself.
    fn list_items(&self, node: AstNodeId) -> Vec<AstNodeId> {
        let items = self.ast.child_ids(node);
        match self.ast.node(node).detail {
            AstNodeDetail::Container(ContainerKind::Tuple) if !items.is_empty() => items.to_vec(),
            _ => vec![node],
        }
    }

    /// Lowers the `expr` of `return expr`.
    fn lower_returned(&mut self, expr: AstNodeId) -> Rval {
        match &self.list_items(expr)[..] {
            &[only] => self.lower_expr(only, false),
            items => {
                let results = items.iter().map(|&item| self.lower_expr(item, false));
                let results = RvalKind::Results(results.collect());
                Rval::new(Some(expr), self.ast.origin_span(expr), results)
            }
        }
    }

    /// Result `idx` of `call`, the value of a call that returns several.
    fn result_of(call: &Rval, idx: usize) -> Rval {
        let mut result = call.clone();
        if let RvalKind::Var(lval) = &mut result.kind {
            lval.offsets.push(LvalOffset::result(idx));
        }
        result
    }

    /// Lowers the `expr` of `return expr` into the named results, and returns their value.
    fn assign_named_results(&mut self, expr: AstNodeId) -> Option<Rval> {
        let results = self.named_results.clone();
        let mut values = Vec::with_capacity(results.len());
        for item in self.list_items(expr) {
            let (value, points_to) = self.lower_assigned_value(None, item);
            values.push((self.stage(value), points_to));
        }
        if let ([(all, _)], 2..) = (&values[..], results.len()) {
            values = (0..results.len())
                .map(|idx| (Self::result_of(all, idx), PointsTo::default()))
                .collect();
        }
        for (sym, (value, points_to)) in results.into_iter().zip(values) {
            self.assign_pointer(sym, points_to);
            let dst = Lval::local(sym, value.origin_ast, value.origin);
            let (origin_ast, origin) = (value.origin_ast, value.origin);
            let kind = IlInstrKind::Assign { dst, src: value };
            self.emit(origin_ast, origin, false, true, kind);
        }
        let mut returned = self.named_results_rval(self.ast.origin_span(expr))?;
        returned.origin_ast = Some(expr);
        Some(returned)
    }

    /// The value of a bare `return` in a function with named results.
    fn named_results_rval(&mut self, origin: OriginSpan) -> Option<Rval> {
        for symbol in self.named_results.clone() {
            self.update_pointer(symbol);
        }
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
            _ => Some(Rval::new(None, origin, RvalKind::Results(results))),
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
                    self.unreached.push(self.ast.node(stmt).span);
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
                                        self.resolver.define_local(scope, name_node);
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
                    let rv = self.lower_returned(expr);
                    Some(self.stage(rv))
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
                    self.switch_to_label(lbl_bb, id);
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
                // `c <- x.v` reads `x.v` and not all of `x`.
                if self.ast.node(id).detail != AstNodeDetail::Send {
                    inputs.extend(names_in(self.ast, id, |name| self.lower_expr(name, false)));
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
                self.doubt_assigned_in(id);
            }
            _ => {
                let _ = self.lower_expr(id, true);
            }
        }
    }

    /// Go evaluates the operands and calls of both sides in the order they are written, then
    /// stores the values.
    fn lower_assign(&mut self, id: AstNodeId) {
        let targets = self.lower_targets(id);
        let values = self.lower_assigned(id);
        self.assign_values(id, targets, values);
    }

    /// Evaluates the right side of the assignment `id`. Gives a value for each target, and what
    /// the value points to.
    fn lower_assigned(&mut self, id: AstNodeId) -> Vec<(Rval, PointsTo)> {
        let &[lhs, .., rhs] = self.ast.child_ids(id) else {
            return Vec::new();
        };
        let origin = self.ast.origin_span(id);

        let lhs_items = self.list_items(lhs);
        let rhs_items = self.list_items(rhs);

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
            let value = Rval::new(
                tmp_lval.origin_ast,
                tmp_lval.origin,
                RvalKind::Var(tmp_lval),
            );
            let is_call = matches!(
                self.ast.node(rhs_items[0]).kind,
                AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast
            );
            let part = |(idx, &target): (usize, &AstNodeId)| {
                let part = match idx {
                    _ if is_call => Self::result_of(&value, idx),
                    0 => value.clone(),
                    // The `ok` of `v, ok := m[k]`, `x.(T)` or `<-ch`.
                    _ => Rval::new(None, self.ast.origin_span(target), RvalKind::Literal),
                };
                (part, PointsTo::default())
            };
            return lhs_items.iter().enumerate().map(part).collect();
        }

        // Case 2: Parallel assignment `a, b := e1, e2` or single `a := e1`.
        // Eagerly evaluate all RHS expressions into temps before writing any LHS (handles `a, b = b, a`).
        let pair_count = lhs_items.len().min(rhs_items.len());
        let mut staged: Vec<(Rval, PointsTo)> = Vec::with_capacity(pair_count);
        for &r_node in &rhs_items {
            // A rule on `p, q = r, s` could not be led back to for each of them.
            let is_copy = self.addressed_var(r_node).is_none();
            let assignment = (pair_count == 1 || !is_copy).then_some(id);
            let (rv, points_to) = self.lower_assigned_value(assignment, r_node);
            let rv = if pair_count > 1 { self.stage(rv) } else { rv };
            staged.push((rv, points_to));
        }

        staged
    }

    /// Evaluates `node`, which `assignment` assigns, and gives what the value points to. Without an
    /// `assignment`, a rule on that has no effect on the pointer.
    fn lower_assigned_value(
        &mut self,
        assignment: Option<AstNodeId>,
        node: AstNodeId,
    ) -> (Rval, PointsTo) {
        let known = self.address_in(assignment, node);
        let possible = self.possible_targets(node);
        let value = match known {
            Some(pointee) => self.lower_address(pointee),
            None => self.lower_expr(node, false),
        };
        let points_to = PointsTo {
            known,
            possible,
            is_new: self.is_new_object(node),
        };
        (value, points_to)
    }

    /// Whether `node` is `&T{}`, `new(T)`, or a pointer that has such an address.
    fn is_new_object(&self, node: AstNodeId) -> bool {
        let kind = |id| self.ast.node(id).kind;
        let first = self.ast.child_ids(node).first().copied();
        match (kind(node), first) {
            (AstNodeKind::Identifier, _) => self.points_to_own(node),
            (AstNodeKind::UnaryOp, Some(inner)) => {
                self.ast.op_text(node) == "&" && kind(inner) == AstNodeKind::Container
            }
            (AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast, Some(callee)) => {
                self.ast.node_text(callee) == "new" && self.resolver.lookup(callee).is_none()
            }
            _ => false,
        }
    }

    /// Whether `name` is a pointer that surely points to something that this function made.
    fn points_to_own(&self, name: AstNodeId) -> bool {
        let var = self.resolver.lookup(name);
        var.is_some_and(|(pointer, is_global)| !is_global && self.pointers.is_to_own(pointer))
    }

    /// What `node` points to, if it is `&x` or a known pointer.
    fn address_in(&mut self, assignment: Option<AstNodeId>, node: AstNodeId) -> Option<Pointee> {
        let (var, name) = match self.addressed_var(node) {
            Some(var) => (var, self.ast.child_ids(node)[0]),
            None => (self.follow_pointer(node)?, node),
        };
        Some(Pointee {
            var,
            address: node,
            name,
            assignment,
            evaluated: IlNodeId(self.next_instr),
            copied: IlNodeId(self.next_instr),
        })
    }

    /// The variables that `node`, which is `p` or `*pp`, may point to.
    fn possible_targets(&self, node: AstNodeId) -> BTreeSet<VarBase> {
        if let Some(outer) = self.deref_operand(node) {
            let outer = self.possible_targets(outer).into_iter();
            return outer.flat_map(|var| self.pointers.targets(var)).collect();
        }
        if self.resolver.hidden.contains(&node) {
            let known = self.hidden_pointers.get(self.ast.node_text(node));
            return known.cloned().unwrap_or_default();
        }
        let is_name = self.ast.node(node).kind == AstNodeKind::Identifier;
        match self.resolver.lookup(node).filter(|_| is_name) {
            Some((symbol, false)) => self.pointers.targets(VarBase::Local(symbol)),
            _ => BTreeSet::new(),
        }
    }

    /// Evaluates the left side of the assignment `id`.
    fn lower_targets(&mut self, id: AstNodeId) -> Vec<Target> {
        let Some(&lhs) = self.ast.child_ids(id).first() else {
            return Vec::new();
        };
        let nodes = self.list_items(lhs);
        let mut targets: Vec<Target> = nodes.iter().map(|&node| self.lower_target(node)).collect();
        let mut moved = self.local_vars(&nodes);
        moved.extend(targets.iter().flat_map(Target::moved_pointers));
        for target in &mut targets {
            if let Target::Place {
                place: Some(place),
                others,
                ..
            } = target
                && let VarBase::Local(pointer) = place.base
                && moved.contains(&pointer)
                && !others.is_empty()
            {
                // In `p, *p = q, v` and `*pp, *p = q, v`, the write goes to where `p` pointed before.
                let old = Lval::local(pointer, None, place.origin);
                let old = self.stage(Rval::new(None, place.origin, RvalKind::Var(old)));
                place.base = place_of(&old).map_or(place.base, |old| old.base);
            }
        }
        targets
    }

    /// Assigns `values` to the `targets` of the assignment `id`.
    fn assign_values(
        &mut self,
        id: AstNodeId,
        targets: Vec<Target>,
        values: Vec<(Rval, PointsTo)>,
    ) {
        let is_short_decl =
            self.ast.op_text(id) == ":=" || self.ast.node(id).detail == AstNodeDetail::VarDecl;
        let origin = self.ast.origin_span(id);
        let first = IlNodeId(self.next_instr);
        let is_parallel = targets.len() > 1;
        let mut pairs: Vec<_> = targets.into_iter().zip(values).collect();
        // In `p, p.v = q, v`, the write goes to where `p` pointed before, so `p` is moved last. If `p`
        // is a struct, `p.v` is a part of what it gets.
        pairs.sort_by_key(|(target, _)| self.moves_reference(target));
        for (target, (src, points_to)) in pairs {
            self.assign_to((id, origin), target, src, is_short_decl, points_to);
        }
        if is_parallel {
            // In `*p, q = v, p`, what `q` gets was read before the write.
            self.update_possible(first, &[], None);
        }
    }

    /// Whether an assignment to `target` makes a parameter refer to something else.
    fn moves_reference(&self, target: &Target) -> bool {
        let assigned = match target {
            Target::Name(name) => self.local_vars(&[*name]).into_iter().collect(),
            Target::Place { .. } => target.moved_pointers(),
        };
        let mut assigned = assigned.iter();
        assigned.any(|var| self.resolver.reference_params.contains(var))
    }

    /// Evaluates what is assigned to, without what is stored there.
    fn lower_target(&mut self, id: AstNodeId) -> Target {
        if self.ast.node(id).kind == AstNodeKind::Identifier {
            return Target::Name(id);
        }
        let mut levels = 0;
        let mut node = id;
        while let Some(inner) = self.inner_place(node)
            && self.known_pointer(inner).is_none()
        {
            levels += 1;
            node = inner;
        }
        let place = self.lower_lval(id, false);
        let mut others = Vec::new();
        if let Some(place) = &place {
            self.add_destinations(place.base, levels, &mut others);
        }
        let is_only = levels == 1
            && place
                .as_ref()
                .is_some_and(|place| self.pointers.only_target(place.base).is_some());
        Target::Place {
            place,
            levels,
            others,
            is_only,
        }
    }

    /// Adds the variables that a write through `levels` pointers, of which `pointer` is the first,
    /// possibly goes to, each with the levels that remain: it is not known where they lead.
    fn add_destinations(&self, pointer: VarBase, levels: usize, found: &mut Vec<(VarBase, usize)>) {
        if levels == 0 {
            return;
        }
        for var in self.pointers.targets(pointer) {
            if levels == 1 || self.pointers.targets(var).is_empty() {
                found.push((var, levels - 1));
            } else {
                self.add_destinations(var, levels - 1, found);
            }
        }
    }

    /// The `p` of `*p`, `p.v` and `p[i]`.
    fn inner_place(&self, id: AstNodeId) -> Option<AstNodeId> {
        match self.ast.node(id).kind {
            AstNodeKind::Attribute | AstNodeKind::Subscript => {
                self.ast.child_ids(id).first().copied()
            }
            _ => self.deref_operand(id),
        }
    }

    /// Assigns `src` to `target` in the statement `id`, which a trace shows at `origin`. `points_to` is
    /// what `src` points to.
    fn assign_to(
        &mut self,
        (id, origin): (AstNodeId, OriginSpan),
        target: Target,
        src: Rval,
        is_short_decl: bool,
        points_to: PointsTo,
    ) {
        let (place, levels, others, is_only) = match target {
            Target::Name(name) => (self.lower_lval(name, is_short_decl), 0, Vec::new(), false),
            Target::Place {
                place,
                levels,
                others,
                is_only,
            } => (place, levels, others, is_only),
        };
        let Some(dst) = place else {
            return;
        };
        if let Some(symbol) = whole_local(&dst)
            && levels == 0
        {
            self.assign_pointer(symbol, points_to);
        } else {
            if let Some(pointee) = points_to.known {
                // Stored where any code may find it.
                self.hand_out(pointee.var, origin);
            }
            if let Some(symbol) = whole_local(&dst) {
                self.written_through.insert(symbol);
            }
            if let VarBase::Local(symbol) = dst.base
                && levels > 1
            {
                self.written_deeper.insert(symbol);
            }
            for &(var, levels) in &others {
                if let VarBase::Local(moved) = var
                    && levels == 0
                    && dst.offsets.is_empty()
                {
                    self.doubt(moved);
                    self.pointers.set_possible(moved, points_to.vars());
                }
            }
        }
        let (base, offsets) = (dst.base, dst.offsets.clone());
        let kind = IlInstrKind::Assign { dst, src };
        let first = self.push_instr(Some(id), origin, true, false, kind);
        for (var, _) in others {
            if is_only {
                self.copy_silently(var, base, &offsets);
            } else {
                self.add_silently(var, base, &offsets);
            }
        }
        self.update_possible(first, &offsets, Some(base));
    }

    /// Follows that something that points to `points_to` is assigned to `pointer`.
    fn assign_pointer(&mut self, pointer: SymbolId, points_to: PointsTo) {
        self.pointers.forget(pointer);
        let in_literals = self.assigned_in_literals.get(&pointer);
        if let Some(pointee) = points_to.known.filter(|_| in_literals.is_none()) {
            self.pointers.set_known(pointer, pointee);
            return;
        }
        let mut vars = points_to.vars();
        vars.extend(in_literals.into_iter().flatten());
        self.pointers.set_possible(pointer, vars);
        if points_to.is_new || points_to.known.is_some() {
            self.pointers.set_new(pointer);
        }
    }

    /// The `p` of `*p`.
    fn deref_operand(&self, id: AstNodeId) -> Option<AstNodeId> {
        let is_deref =
            self.ast.node(id).kind == AstNodeKind::UnaryOp && self.ast.op_text(id) == "*";
        self.ast.child_ids(id).first().copied().filter(|_| is_deref)
    }

    /// Whether `id` is an address, `&x`, or a pointer that surely has the address of something that
    /// this function made.
    fn is_address(&self, id: AstNodeId) -> bool {
        match self.ast.node(id).kind {
            AstNodeKind::Identifier => self.points_to_own(id),
            AstNodeKind::UnaryOp => self.ast.op_text(id) == "&" || self.known_pointer(id).is_some(),
            _ => false,
        }
    }

    /// The variable that `id` reads, `p` or `*pp`, if it is known what that points to.
    fn known_pointer(&self, id: AstNodeId) -> Option<SymbolId> {
        let var = if self.ast.node(id).kind == AstNodeKind::Identifier {
            let (symbol, is_global) = self.resolver.lookup(id)?;
            (!is_global).then_some(VarBase::Local(symbol))?
        } else {
            let outer = self.known_pointer(self.deref_operand(id)?)?;
            self.pointers.get(outer)?.var
        };
        match var {
            VarBase::Local(symbol) => self.pointers.get(symbol).map(|_| symbol),
            _ => None,
        }
    }

    /// What the pointer `id` points to, if that is known. From here on, a rule that matches the
    /// address in the pointer has its effect on `id`.
    fn follow_pointer(&mut self, id: AstNodeId) -> Option<VarBase> {
        let pointer = self.known_pointer(id)?;
        let pointee = self.pointers.get(pointer)?;
        let mut name = id;
        while let Some(inner) = self.deref_operand(name) {
            name = inner;
        }
        // Like any other read, this notes which variable the name stands for.
        self.resolver.resolve_read(name);
        let assignment = pointee.assignment.map(|id| self.with_declaration(id));
        let assignment = assignment.unwrap_or_default();
        let mut route = vec![id];
        if pointee.name == pointee.address {
            route.extend(assignment);
            route.push(pointee.address);
        } else {
            // The assignment comes last, since `p, q := &x, &y` has several addresses.
            route.extend([pointee.address, pointee.name]);
            route.extend(assignment);
        }
        self.lead_back(&route);
        self.pointer_reads.push((id, pointee));
        if self.is_changed_since(pointee.evaluated, pointee.var) {
            self.changed_since_address.insert(id);
        }
        Some(pointee.var)
    }

    /// The assignment `id`, with the `var` statement that consists of it.
    fn with_declaration(&self, id: AstNodeId) -> Vec<AstNodeId> {
        let parent = self.ast.node(id).parent;
        let declaration = parent.filter(|&parent| {
            let is_declaration = self.ast.node(parent).kind == AstNodeKind::Declaration;
            is_declaration && self.ast.child_ids(parent).len() == 1
        });
        std::iter::once(id).chain(declaration).collect()
    }

    /// Gives each expression in `route` the effect of a rule that matches one of those after it.
    fn lead_back(&mut self, route: &[AstNodeId]) {
        for step in route.windows(2) {
            let span = self.ast.node(step[1]).span;
            self.addresses.insert(step[0], (step[1], span));
        }
    }

    /// Whether the instruction `first` or a later one may have written to `var`, or to what it is
    /// known to lead to. Goes by the order of lowering, so on another way counts as well.
    fn is_changed_since(&self, first: IlNodeId, var: VarBase) -> bool {
        let mut pointees = self.pointers.pointees(var);
        self.is_written_since(first, var)
            || pointees.any(|pointee| self.is_written_since(first, pointee.var))
    }

    /// The address of `var` as the value of the expression at `whole`, which names `var` at `name`.
    fn address_of(&self, var: VarBase, whole: Position, name: Position) -> Rval {
        // What a pointer to a pointer leads to is only up to date in the last variable.
        let var = whole_var(self.last_pointed(var), name.0, name.1);
        let var = Rval::new(name.0, name.1, RvalKind::Var(var));
        Rval::new(whole.0, whole.1, RvalKind::Unary(Box::new(var)))
    }

    /// The value of the expression that `pointee` is the address of.
    fn lower_address(&self, pointee: Pointee) -> Rval {
        let (address, name) = (self.position(pointee.address), self.position(pointee.name));
        self.address_of(pointee.var, address, name)
    }

    fn position(&self, id: AstNodeId) -> Position {
        (Some(id), self.ast.origin_span(id))
    }

    /// Follows that the code at `origin` gets the address of `var`. If that is a pointer itself, it
    /// may point to something else afterwards, or not: what is written through it may be lost.
    fn hand_out(&mut self, var: VarBase, origin: OriginSpan) {
        let pointees = self.pointers.pointees(var).map(|pointee| pointee.var);
        let exposed: Vec<VarBase> = std::iter::once(var).chain(pointees).collect();
        for var in exposed.into_iter().rev() {
            let VarBase::Local(pointer) = var else {
                continue;
            };
            if let Some(pointee) = self.pointers.get(pointer) {
                self.doubt(pointer);
                self.unfollowed.insert(var, origin.range);
                self.unfollowed.insert(pointee.var, origin.range);
            }
            self.pointers.set_uncertain(pointer);
        }
    }

    /// Follows that `pointer` may point to something else than it was known to.
    fn doubt(&mut self, pointer: SymbolId) {
        if self.pointers.get(pointer).is_some() {
            self.update_pointer(pointer);
        }
        self.pointers.doubt(pointer);
    }

    /// The variable at the end of `var`, `*var`, `**var` and so on.
    fn last_pointed(&self, var: VarBase) -> VarBase {
        let last = self.pointers.pointees(var).last();
        last.map_or(var, |pointee| pointee.var)
    }

    /// Gives `pointer`, if it stands for a variable, a new copy of what is there.
    fn update_pointer(&mut self, pointer: SymbolId) {
        let Some(pointee) = self.pointers.get(pointer) else {
            return;
        };
        if !self.is_changed_since(pointee.copied, pointee.var) {
            return;
        }
        // A source that matches the address still holds, but a sanitizer does not.
        let nowhere = (None, self.outside_of_rules());
        let var = self.address_of(pointee.var, nowhere, nowhere);
        let both = RvalKind::Binary(Box::new(var), Box::new(self.rules_on(pointee)));
        let src = Rval::new(None, nowhere.1, both);
        self.assign_silently(Lval::local(pointer, None, nowhere.1), src);
        let copied = IlNodeId(self.next_instr);
        self.pointers
            .set_known(pointer, Pointee { copied, ..pointee });
    }

    /// A clean value that has only the taint of sources that match the address or its assignment.
    fn rules_on(&mut self, pointee: Pointee) -> Rval {
        let (name, name_origin) = self.position(pointee.name);
        let name = Rval::new(name, name_origin, RvalKind::Literal);
        let (address, origin) = self.position(pointee.address);
        let address = Rval::new(address, origin, RvalKind::Unary(Box::new(name)));
        let Some(assignment) = pointee.assignment else {
            return address;
        };
        // Reads nothing, at a node that leads back to the assignment.
        let target = self.ast.child_ids(assignment)[0];
        let mut route = vec![target];
        route.extend(self.with_declaration(assignment));
        self.lead_back(&route);
        let (target, target_origin) = self.position(target);
        let nothing = Lval::temp(self.fresh_temp(), target, target_origin);
        let nothing = Rval::new(target, target_origin, RvalKind::Var(nothing));
        let both = RvalKind::Binary(Box::new(address), Box::new(nothing));
        Rval::new(None, self.outside_of_rules(), both)
    }

    fn update_pointers(&mut self) {
        let pointers: Vec<SymbolId> = self.pointers.known().collect();
        for pointer in pointers {
            self.update_pointer(pointer);
        }
    }

    /// Whether other functions use `var` as well.
    fn is_shared(&self, var: VarBase) -> bool {
        match var {
            VarBase::Local(symbol) => {
                self.captured.contains(&symbol)
                    || owner(&self.resolver.symbols, symbol) != Some(self.callable)
            }
            _ => true,
        }
    }

    /// The known pointers that other functions use as well.
    fn shared_pointers(&self) -> Vec<SymbolId> {
        let known = self.pointers.known();
        known
            .filter(|&pointer| self.is_shared(VarBase::Local(pointer)))
            .collect()
    }

    /// Follows that the function literal `id` can use the variables around it from here on.
    fn capture(&mut self, id: AstNodeId) {
        let origin = self.ast.origin_span(id);
        let nodes = subtree(self.ast, id);
        self.hide_own_names(&[id]);
        let mut captured = self.local_vars(&nodes);
        self.pointers.add_pointees(&mut captured);
        // In the literal, a pointer from outside and what it points to are two names.
        for &pointer in &captured {
            if let Some(pointee) = self.pointers.get(pointer) {
                self.unfollowed
                    .insert(VarBase::Local(pointer), origin.range);
                self.unfollowed.insert(pointee.var, origin.range);
                self.hand_out(pointee.var, origin);
            }
        }
        self.captured.extend(&captured);
        self.follow_hidden(&nodes);
        for node in nodes {
            for (pointer, vars) in self.pointers_assigned_by(node) {
                let points_to = PointsTo {
                    known: None,
                    possible: self.pointers.targets(VarBase::Local(pointer)),
                    is_new: self.pointers.is_to_own(pointer),
                };
                self.doubt(pointer);
                let assigned = self.assigned_in_literals.entry(pointer).or_default();
                assigned.extend(vars);
                self.assign_pointer(pointer, points_to);
            }
        }
        self.resolver.hidden.clear();
        let pointers = self.pointers.for_literal(&captured);
        for &pointer in &captured {
            let targets = pointers.targets(VarBase::Local(pointer));
            let known = self.targets_in_literals.entry(pointer);
            known
                .and_modify(|known| known.retain(|var| targets.contains(var)))
                .or_insert(targets);
        }
        self.nested_lambdas.push(NestedLiteral {
            node: id,
            scope: self.resolver.current_scope(),
            pointers,
        });
    }

    /// The pointers that `node` gives a new value if it is an assignment, each with what it then may
    /// point to. Those that it declares are [hidden](SymbolResolver::hidden).
    fn pointers_assigned_by(&self, node: AstNodeId) -> Vec<(SymbolId, BTreeSet<VarBase>)> {
        let mut found = Vec::new();
        if let Some(VarBase::Local(pointer)) = self.addressed_var(node) {
            // Code that gets the address may assign something else.
            found.push((pointer, BTreeSet::new()));
        }
        for (target, vars) in self.assigned_by(node) {
            let pointers = match self.deref_operand(target) {
                Some(pointer) => self.possible_targets(pointer),
                None => {
                    let named = self.local_vars(&[target]).into_iter();
                    named.map(VarBase::Local).collect()
                }
            };
            for pointer in pointers {
                if let VarBase::Local(pointer) = pointer {
                    found.push((pointer, vars.clone()));
                }
            }
        }
        found
    }

    /// The targets of `node` if it is an assignment, each with what it then may point to.
    fn assigned_by(&self, node: AstNodeId) -> Vec<(AstNodeId, BTreeSet<VarBase>)> {
        let Some(Assignment {
            targets, values, ..
        }) = assignment(self.ast, node)
        else {
            return Vec::new();
        };
        let values = values.map(|values| self.list_items(values));
        let mut values = values.into_iter().flatten();
        let targets = self.list_items(targets).into_iter();
        let assigned = targets.map(|target| {
            let mut vars = BTreeSet::new();
            if let Some(value) = values.next() {
                vars = self.possible_targets(value);
                vars.extend(self.addressed_var(value));
            }
            (target, vars)
        });
        assigned.collect()
    }

    /// The variables of functions that the names among `nodes` stand for at the current place.
    fn local_vars(&self, nodes: &[AstNodeId]) -> BTreeSet<SymbolId> {
        let names = nodes.iter().copied();
        let names = names.filter(|&id| self.ast.node(id).kind == AstNodeKind::Identifier);
        let vars = names.filter_map(|name| self.resolver.lookup(name));
        vars.filter(|&(_, is_global)| !is_global)
            .map(|(symbol, _)| symbol)
            .collect()
    }

    /// The variable whose address `node` takes.
    fn addressed_var(&self, node: AstNodeId) -> Option<VarBase> {
        if self.ast.node(node).kind == AstNodeKind::UnaryOp
            && self.ast.op_text(node) == "&"
            && let Some(&inner) = self.ast.child_ids(node).first()
            && self.ast.node(inner).kind == AstNodeKind::Identifier
        {
            return match self.resolver.lookup(inner)? {
                (symbol, true) => Some(VarBase::Global(symbol)),
                (symbol, false) => Some(VarBase::Local(symbol)),
            };
        }
        None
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
        let &[target, value, ..] = &kids[..] else {
            return;
        };
        // Both sides are parsed as lists, which have one item here.
        let (target_id, value) = (self.list_items(target)[0], self.list_items(value)[0]);
        let target = self.lower_target(target_id);
        let lhs_rv = match &target {
            Target::Name(name) => self.lower_expr(*name, false),
            Target::Place { place, .. } => {
                let kind = place.clone().map_or(RvalKind::Literal, RvalKind::Var);
                Rval::new(Some(target_id), self.ast.origin_span(target_id), kind)
            }
        };
        let rhs_rv = self.lower_expr(value, false);
        let operands = RvalKind::Binary(Box::new(lhs_rv), Box::new(rhs_rv));
        let combined = Rval::new(Some(id), origin, operands);
        self.assign_to((id, origin), target, combined, false, PointsTo::default());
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
        let captured_recv = receiver.map(|rv| self.stage(rv));
        let mut captured_args = Vec::with_capacity(kids.len() - 1);
        for &arg_node in &kids[1..] {
            if self.is_type_args(arg_node) {
                // Skip generic type argument list `[T]`.
                continue;
            }
            let rv = self.lower_expr(arg_node, false);
            captured_args.push(self.stage(rv));
        }
        let captured_callee = match callee {
            CallTarget::Dynamic(rv) => CallTarget::Dynamic(Box::new(self.stage(*rv))),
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

    /// Evaluates `rv` here, for a use further on.
    fn stage(&mut self, rv: Rval) -> Rval {
        let orig_ast = rv.origin_ast;
        let orig_span = rv.origin;
        let tmp = self.fresh_temp();
        self.staged.insert(tmp);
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

    /// Evaluates the channel of a case of a `select` and what it sends, or gives what it receives.
    fn lower_communication(&mut self, case: AstNodeId) -> Vec<(Rval, PointsTo)> {
        let &[communication] = split_case(self.ast, case).0 else {
            return Vec::new();
        };
        if self.ast.node(communication).kind == AstNodeKind::Assign {
            return self.lower_assigned(communication);
        }
        self.lower_stmt(communication, None);
        Vec::new()
    }

    /// Lowers Go `expression_switch_statement`, `type_switch_statement` and `select_statement`.
    ///
    /// Enforces **no implicit fallthrough**: each case exits directly to `merge_bb`
    /// unless it executes an explicit `fallthrough` statement, which transfers control
    /// directly to the immediately following case body!
    ///
    /// A `select` evaluates the channels and sent values of all its cases first. Any of them may
    /// then run, but one of them does: without a case, it waits for ever.
    fn lower_switch(&mut self, id: AstNodeId, label: Option<String>) {
        let ast = self.ast;
        let is_select = ast.node(id).detail == AstNodeDetail::Select;
        let kids = ast.child_ids(id).to_vec();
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

        // One of the cases of a `select` runs, unless the parser did not understand all of them.
        let is_error = AstNodeKind::Opaque(IncompleteCode::SyntaxParseError);
        let is_complete_select = is_select
            && subtree(ast, id)
                .iter()
                .all(|&id| ast.node(id).kind != is_error);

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
            .position(|&c| ast.node(c).detail == AstNodeDetail::Clause(ClauseKind::Default));
        // The case that runs if none of the others does.
        let fallback_idx =
            default_idx.or(cases.len().checked_sub(1).filter(|_| is_complete_select));

        let mut received = Vec::new();
        if is_select {
            received.extend(
                cases
                    .iter()
                    .map(|&case_id| self.lower_communication(case_id)),
            );
        }

        // Branch to each case in turn, testing the expressions of a `switch` top-to-bottom.
        for (idx, &case_id) in cases.iter().enumerate() {
            if Some(idx) == fallback_idx {
                continue;
            }
            let mut cond_rv = Rval::new(None, ast.origin_span(case_id), RvalKind::Literal);
            if !is_select {
                for &expr in split_case(ast, case_id).0 {
                    cond_rv = self.lower_expr(expr, false);
                }
            }
            let next_check_bb = self.new_block();
            self.terminate_branch(cond_rv, body_bbs[idx], next_check_bb);
            self.switch_to(next_check_bb);
        }

        if let Some(idx) = fallback_idx {
            self.terminate_goto(body_bbs[idx], EdgeKind::Normal);
        } else if is_complete_select {
            // `select {}` waits for ever. Others still see what the function wrote, as after a
            // return, but the deferred calls have not run.
            self.terminate_return(None);
            self.exited_via_return = false;
        } else {
            self.terminate_goto(merge_bb, EdgeKind::Normal);
        }

        let base_defers_len = self.defers.len();
        let mut reachable_defers = Vec::new();

        // Lower each case body with NO implicit fallthrough (explicit `fallthrough` only).
        for (idx, &case_id) in cases.iter().enumerate() {
            self.switch_to(body_bbs[idx]);
            let case_scope = self.resolver.current_scope();
            self.resolver
                .push_scope(Some(case_scope), false, Some(self.callable));

            let (tests, body) = split_case(ast, case_id);
            if let (&[communication], Some(values)) = (tests, received.get_mut(idx))
                && ast.node(communication).kind == AstNodeKind::Assign
            {
                let targets = self.lower_targets(communication);
                self.assign_values(communication, targets, std::mem::take(values));
            }

            let mut explicit_fallthrough = false;
            for &stmt in body {
                if self.terminated && self.ast.node(stmt).kind != AstNodeKind::LabeledStmt {
                    self.unreached.push(self.ast.node(stmt).span);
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

        let has_pred = self.edges.iter().any(|&(_, to, _)| to == merge_bb);
        if has_pred {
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
                    let lhs_items = self.list_items(lhs);
                    range_info = Some((lhs_items, elem_rv, is_short_decl));
                } else if let Some(&rhs) = rkids.first() {
                    // `for range x`: no variable, but the loop still ends.
                    let src_rv = self.lower_expr(rhs, true);
                    range_info = Some((Vec::new(), src_rv, false));
                }
            } else {
                // Condition-only `for cond { ... }`.
                cond_node = Some(clause_id);
            }
        }

        self.terminate_goto(header_bb, EdgeKind::Normal);
        let mut repeated = kids;
        if let AstNodeDetail::Container(ContainerKind::Other) = self.ast.node(repeated[0]).detail {
            // In `init; condition; update`, the first runs only once.
            let clauses = self.ast.child_ids(repeated[0]);
            repeated.splice(..1, clauses.iter().skip(1).copied());
        }
        self.switch_to_loop(header_bb, &repeated);
        let first = IlNodeId(self.next_instr);
        let first_read = self.pointer_reads.len();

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
            let targets = lhs_items.into_iter();
            let targets: Vec<_> = targets.map(|id| (id, self.lower_target(id))).collect();
            for (target_id, target) in targets {
                let at = (id, self.ast.origin_span(target_id));
                self.assign_to(
                    at,
                    target,
                    elem_rv.clone(),
                    is_short_decl,
                    PointsTo::default(),
                );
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
        self.leave_loop(first, first_read);
        self.resolver.pop_scope();

        let has_exit_pred = self.edges.iter().any(|&(_, to, _)| to == exit_bb);
        if has_exit_pred {
            // The loop may also end after its body has run.
            if let Some(pointers) = self.pointers_at.remove(&header_bb) {
                self.leave_pointers(exit_bb, pointers);
            }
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

    fn is_literal(&self) -> bool {
        self.ast.node(self.node).kind == AstNodeKind::Lambda
    }

    /// Evaluates what an element is read or written with.
    fn lower_index(&mut self, element: AstNodeId, index: AstNodeId) {
        let index = self.lower_expr(index, false);
        let at = index.origin;
        self.indexes.entry(element).or_default().push(index.clone());
        if let Some(kind) = unfollowed_index(self.is_literal(), index) {
            self.emit(None, at, false, true, kind);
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
                    let sym = self.resolver.define_local(scope, id);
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
                let mut base = self.lower_place(kids[0])?;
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
                let mut base = self.lower_place(kids[0])?;
                self.lower_index(id, kids[1]);
                base.offsets.push(LvalOffset::DynamicIndex);
                base.origin_ast = Some(id);
                base.origin = origin;
                Some(base)
            }
            // `(*p).f` is `p.f`.
            AstNodeKind::UnaryOp if let Some(pointer) = self.deref_operand(id) => {
                self.lower_place(pointer)
            }
            _ => place_of(&self.lower_expr(id, false)),
        }
    }

    /// The place that a field or element of `id` is in. A pointer that is not known to point to a
    /// certain variable stands for what it points to.
    fn lower_place(&mut self, id: AstNodeId) -> Option<Lval> {
        match self.follow_pointer(id) {
            Some(var) => Some(whole_var(var, Some(id), self.ast.origin_span(id))),
            None => self.lower_lval(id, false),
        }
    }

    /// Lowers `id`, which a field or element is read from. Gives back the value of something that
    /// is not modeled, such as `os` in `os.Args[1]`.
    fn lower_base(&mut self, id: AstNodeId) -> Result<Lval, Rval> {
        let base = self.lower_expr(id, false);
        if matches!(base.kind, RvalKind::Literal) {
            return Err(base);
        }
        place_of(&base)
            .or_else(|| place_of(&self.stage(base.clone())))
            .ok_or(base)
    }

    /// Whether `node` is the `[T]` of a generic function, or the `[i]` of an element.
    fn is_type_args(&self, node: AstNodeId) -> bool {
        is_other_or_punctuated_type(self.ast.node(node).detail)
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
                let name = self.ast.node_text(fn_node).to_string();
                // A dot import brings only exported names, which start with a capital.
                if var.is_none()
                    && name.starts_with(char::is_uppercase)
                    && let Some(path) = &self.resolver.dot_import
                {
                    let full_name = format!("\"{path}\".{name}");
                    self.full_names
                        .insert(fn_node, octo_core::LibraryName::Imported(full_name.into()));
                }
                let callee = CallTarget::Direct {
                    name,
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
        if let Some(var) = self.follow_pointer(id) {
            self.hand_out(var, origin);
            return self.address_of(var, self.position(id), self.position(id));
        }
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
                let base = self.lower_base(kids[0]);
                let field_name = self.ast.node_text(kids[1]).to_string();
                let mut base_lval = match base {
                    Ok(lval) => lval,
                    // Keep the inner read so a source or sanitizer matching it still binds.
                    Err(base) => {
                        return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(base)));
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
                let base = self.lower_base(kids[0]);
                self.lower_index(id, kids[1]);
                let mut base_lval = match base {
                    Ok(lval) => lval,
                    Err(base) => {
                        return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(base)));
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
                let kids = self.ast.child_ids(id).to_vec();
                let Some(&operand) = kids.first() else {
                    return Rval::new(Some(id), origin, RvalKind::Literal);
                };
                if self.deref_operand(id).is_some()
                    && let Some(var) = self.follow_pointer(operand)
                {
                    let var = whole_var(var, Some(id), origin);
                    return Rval::new(Some(id), origin, RvalKind::Var(var));
                }
                if let Some(var) = self.addressed_var(id) {
                    self.hand_out(var, origin);
                    let name = self.position(operand);
                    return self.address_of(var, self.position(id), name);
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
                    // Comparing a pointer does not hand it out.
                    let rv = match self.follow_pointer(k) {
                        Some(var) => self.address_of(var, self.position(k), self.position(k)),
                        None => self.lower_expr(k, false),
                    };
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
                let mut kwargs = Vec::new();
                for &arg_node in &kids[1..] {
                    // Skip generic type argument list `[T]`.
                    if self.is_type_args(arg_node) {
                        continue;
                    }
                    if self.is_address(arg_node) {
                        self.address_args.insert(arg_node);
                    }
                    args.push(self.lower_expr(arg_node, false));
                    let node = self.ast.node(arg_node);
                    let splat = AstNodeDetail::Container(ContainerKind::ListSplat);
                    // `f(g())` passes every result of `g`, so a lone call may stand for several.
                    let is_lone_call = kids.len() == 2
                        && matches!(
                            node.kind,
                            AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast
                        );
                    if node.detail == splat || is_lone_call {
                        let marker = Rval::new(None, origin, RvalKind::Literal);
                        kwargs.push((PACK_MARKER.to_string(), marker));
                    }
                }
                if let CallTarget::Direct {
                    name, origin_ast, ..
                } = &callee
                    && let Some(node) = *origin_ast
                    && (name.starts_with('"') || self.full_names.contains_key(&node))
                    && passes_one_value_at_most(self.ast, &args, &kwargs)
                {
                    self.one_value_calls.insert(node);
                }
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
                        kwargs,
                    })),
                );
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
                self.capture(id);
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

fn whole_var(base: VarBase, origin_ast: Option<AstNodeId>, origin: OriginSpan) -> Lval {
    Lval {
        base,
        offsets: Vec::new(),
        origin_ast,
        origin,
    }
}

/// Adds to `same`, other names of `first`, the pointers to them, the pointers to these, and so on.
fn add_pointers_to(first: VarBase, same: &mut BTreeSet<VarBase>, pointers_to: &SecondNames) {
    let mut open: Vec<VarBase> = same.iter().copied().chain([first]).collect();
    while let Some(var) = open.pop() {
        for &pointer in pointers_to.get(&var).into_iter().flatten() {
            if pointer != first && same.insert(pointer) {
                open.push(pointer);
            }
        }
    }
    same.remove(&first);
}

/// The start of the last `goto` to each label in the function `id`, without those of its literals.
fn last_gotos(ast: &NormalizedAst, id: AstNodeId) -> FxHashMap<&str, u32> {
    let mut last = FxHashMap::default();
    let mut open = ast.child_ids(id).to_vec();
    while let Some(id) = open.pop() {
        let node = ast.node(id);
        let kids = ast.child_ids(id);
        if node.kind == AstNodeKind::Lambda {
            continue;
        }
        if let (AstNodeDetail::Jump(JumpKind::Goto), Some(&label)) = (node.detail, kids.first()) {
            let start = last.entry(ast.node_text(label)).or_default();
            *start = node.span.start.max(*start);
        }
        open.extend(kids);
    }
    last
}

/// The names of variables whose address is taken in `id`.
fn addressed_names(ast: &NormalizedAst, id: AstNodeId) -> FxHashSet<&str> {
    let nodes = subtree(ast, id).into_iter();
    let addresses =
        nodes.filter(|&id| ast.node(id).kind == AstNodeKind::UnaryOp && ast.op_text(id) == "&");
    let operands = addresses.filter_map(|id| ast.child_ids(id).first().copied());
    let names = operands.filter(|&id| ast.node(id).kind == AstNodeKind::Identifier);
    names.map(|id| ast.node_text(id)).collect()
}

/// What a statement or a part of one gives a new value. A send, `<-ch` alone and `x++` do not.
struct Assignment {
    targets: AstNodeId,
    /// None if it is not in the code, such as an element in `range`.
    values: Option<AstNodeId>,
    /// Whether it declares its targets, except those that `:=` finds in the same scope.
    declares: bool,
}

fn assignment(ast: &NormalizedAst, id: AstNodeId) -> Option<Assignment> {
    let node = ast.node(id);
    let op = ast.op_text(id);
    let is_range = node.detail == AstNodeDetail::Clause(ClauseKind::Range);
    let is_assignment = match node.kind {
        AstNodeKind::Assign => true,
        _ => is_range && matches!(op, "=" | ":="),
    };
    let (&targets, values) = ast.child_ids(id).split_first()?;
    is_assignment.then(|| Assignment {
        targets,
        values: values.last().copied().filter(|_| !is_range),
        declares: op == ":=" || node.detail == AstNodeDetail::VarDecl,
    })
}

/// Finds the names in code to come that stand for variables declared there.
struct OwnNames<'r, 'a> {
    resolver: &'r SymbolResolver<'a>,
    declared: Vec<&'a str>,
    /// Whether the current place is in a scope of its own, not in that of the resolver.
    is_inner: bool,
    own: FxHashSet<AstNodeId>,
}

impl<'a> OwnNames<'_, 'a> {
    fn add(&mut self, id: AstNodeId) {
        let ast = self.resolver.ast;
        let node = ast.node(id);
        let kids = ast.child_ids(id);
        let assignment = assignment(ast, id).filter(|assignment| assignment.declares);
        let (names, others) = match node.kind {
            AstNodeKind::Identifier => {
                if self.declared.contains(&ast.node_text(id)) {
                    self.own.insert(id);
                }
                return;
            }
            // The last one is the type.
            AstNodeKind::Parameter | AstNodeKind::Declaration
                if kids
                    .first()
                    .is_some_and(|&id| ast.node(id).kind == AstNodeKind::Identifier) =>
            {
                kids.split_at(kids.len() - 1)
            }
            _ if assignment.is_some() => kids.split_at(1),
            _ => (&[][..], kids),
        };
        let is_scope = names.is_empty() && self.is_scope(id);
        let (around, was_inner) = (self.declared.len(), self.is_inner);
        self.is_inner |= is_scope;
        for &kid in others {
            self.add(kid);
        }
        self.is_inner = was_inner;
        if is_scope {
            self.declared.truncate(around);
        }
        for name in names.iter().flat_map(|&name| subtree(ast, name)) {
            if ast.node(name).kind == AstNodeKind::Identifier && !self.is_reused(name) {
                self.declared.push(ast.node_text(name));
                self.own.insert(name);
            }
        }
    }

    /// Whether `:=` assigns to `name`, since the same scope has it already.
    fn is_reused(&self, name: AstNodeId) -> bool {
        !self.is_inner && self.resolver.is_in_current_scope(name)
    }

    fn is_scope(&self, id: AstNodeId) -> bool {
        let ast = self.resolver.ast;
        let node = ast.node(id);
        match node.kind {
            AstNodeKind::Parameter
            | AstNodeKind::Declaration
            | AstNodeKind::Container
            | AstNodeKind::LabeledStmt => false,
            // Those of a function type name nothing.
            AstNodeKind::Parameters => {
                node.parent.map(|id| ast.node(id).kind) != Some(AstNodeKind::Lambda)
            }
            _ => true,
        }
    }
}

/// The local variable that `place` is, unless it is only a part of one.
fn whole_local(place: &Lval) -> Option<SymbolId> {
    match place.base {
        VarBase::Local(symbol) if place.offsets.is_empty() => Some(symbol),
        _ => None,
    }
}

/// The variable, or the part of one, that `value` is or points to.
fn place_of(value: &Rval) -> Option<Lval> {
    match &value.kind {
        RvalKind::Var(lval) => Some(lval.clone()),
        RvalKind::Unary(inner) => place_of(inner),
        _ => None,
    }
}

fn is_pass(ast: &NormalizedAst, id: AstNodeId) -> bool {
    ast.node(id).kind == AstNodeKind::ControlJump
        && ast.node(id).detail == AstNodeDetail::Jump(JumpKind::Pass)
}

/// Splits the children of a Go `Case` into `(case_test_expressions, case_body_statements)`. A case
/// of a `select` tests the statement that sends or receives.
///
/// In `tree-sitter-go`, `expression_case` starts with an `expression_list` (lowered as
/// `Container(Tuple)`) followed by body statements. `type_case` starts with type nodes
/// followed by statements. `default_case` has only body statements.
fn split_case(ast: &NormalizedAst, case: AstNodeId) -> (&[AstNodeId], &[AstNodeId]) {
    let kids = ast.child_ids(case);
    let node = ast.node(case);
    if kids.is_empty() || node.detail == AstNodeDetail::Clause(ClauseKind::Default) {
        return (&[], kids);
    }
    let is_of_select = |switch| ast.node(switch).detail == AstNodeDetail::Select;
    if node.parent.is_some_and(is_of_select) {
        return kids.split_at(1);
    }
    let first_kind = ast.node(kids[0]).kind;
    let first_detail = ast.node(kids[0]).detail;
    if first_kind == AstNodeKind::Container
        && first_detail == AstNodeDetail::Container(ContainerKind::Tuple)
    {
        (&kids[..1], &kids[1..])
    } else if first_kind == AstNodeKind::Identifier
        || (first_kind == AstNodeKind::Container && is_other_or_punctuated_type(first_detail))
    {
        // Type case leading type expression(s).
        let split = kids
            .iter()
            .position(|&k| {
                !matches!(ast.node(k).kind, AstNodeKind::Identifier)
                    && !(ast.node(k).kind == AstNodeKind::Container
                        && is_other_or_punctuated_type(ast.node(k).detail))
            })
            .unwrap_or(kids.len());
        (&kids[..split], &kids[split..])
    } else {
        (&[], kids)
    }
}
