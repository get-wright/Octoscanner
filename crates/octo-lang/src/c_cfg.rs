//! C `FileSymbols` side-table overlay and `NormalizedAst -> FunctionCfg` lowering
//! (Public IR Seam #2 per ADR 0004).
//!
//! Models C `goto` + labels, `switch` with implicit fallthrough & `break`,
//! `for`/`while`/`do-while` loops, pointers & struct fields (`->` and `.`),
//! array subscripts, casts, address-of/dereference (`&x`, `*p`), and local
//! direct/struct-field function-pointer bindings.

use crate::c_family::{
    Condition, Pointees, alternatives, assigns, declaration_parts, declared_names, declared_params,
    is_cast_to_characters, is_declaration, is_unary, joined, partly_written, without_casts,
};
use crate::c_lower::type_property_inputs;
use crate::c_pointers::{Seen, keep_if_uncertain};
use crate::chain::{indexes_on_the_way, not_followed, written_through};
use crate::vocab;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, BasicBlock, BasicBlockId, ByteSpan, CallInstr,
    CallTarget, CallableId, ClauseKind, ContainerKind, EdgeKind, FileCfgs, FileId, FileSymbols,
    FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey, JumpKind,
    LoopKind, Lval, LvalOffset, NormalizedAst, OriginSpan, Rval, RvalKind, ScopeId, ScopeInfo,
    SymbolId, SymbolInfo, TempId, Terminator, VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;

/// Lowers every `function_definition` in a C `NormalizedAst` (plus file-scope globals)
/// into immutable [`FileSymbols`] and per-callable [`FunctionCfg`]s.
pub fn lower_file_to_cfgs(ast: &NormalizedAst, file_id: FileId) -> FileCfgs {
    let mut resolver = CSymbolResolver::new(ast);
    let mod_scope = resolver.push_scope(None, true, None);
    let root_children = ast.child_ids(ast.root).to_vec();
    // The functions that the file defines.
    let definitions = root_children
        .iter()
        .filter(|&&id| ast.node(id).kind == AstNodeKind::FunctionDef);
    let name_of = |&kid| find_fn_declarator(ast, kid).and_then(|(name, _)| name);
    let functions: FxHashSet<String> = definitions
        .filter_map(|&id| ast.child_ids(id).iter().find_map(name_of))
        .collect();

    // Collect top-level global variable declarations (and file-scope function-pointer initializers).
    let mut global_fn_ptrs: FxHashMap<FnPtrKey, Vec<String>> = FxHashMap::default();
    let mut global_vars: FxHashSet<String> = FxHashSet::default();
    for &id in &root_children {
        if ast.node(id).kind == AstNodeKind::Declaration {
            collect_decl_symbols(
                ast,
                id,
                mod_scope,
                &mut resolver,
                &mut global_fn_ptrs,
                &mut global_vars,
            );
        }
    }

    let mut incomplete = Vec::new();
    let mut cfgs = Vec::new();
    let mut next_callable = 0u32;

    // 1. Lower each `function_definition`.
    for &id in &root_children {
        if ast.node(id).kind == AstNodeKind::FunctionDef {
            let callable = CallableId(next_callable);
            next_callable += 1;
            let cfg = lower_c_function(
                ast,
                file_id,
                callable,
                id,
                mod_scope,
                &global_fn_ptrs,
                &global_vars,
                &functions,
                &mut resolver,
                &mut incomplete,
            );
            cfgs.push(cfg);
        }
    }

    // 2. If there are no functions (e.g. a snippet file), emit a stub module CFG?
    // Still preserve any top-level Opaque diagnostics.
    if cfgs.is_empty() {
        for &id in &root_children {
            if let AstNodeKind::Opaque(code) = ast.node(id).kind {
                let origin = ast.origin_span(id);
                incomplete.push(IncompleteSiteKey::new(
                    origin.file,
                    origin.range,
                    code,
                    None,
                ));
            }
        }
    }

    crate::chain::record_cfg_facts(&mut cfgs, ast, &resolver.symbols);
    FileCfgs {
        symbols: resolver.symbols,
        cfgs,
        incomplete,
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_c_function<'a>(
    ast: &'a NormalizedAst,
    file_id: FileId,
    callable: CallableId,
    fn_id: AstNodeId,
    mod_scope: ScopeId,
    global_fn_ptrs: &FxHashMap<FnPtrKey, Vec<String>>,
    global_vars: &FxHashSet<String>,
    functions: &FxHashSet<String>,
    resolver: &mut CSymbolResolver<'a>,
    incomplete: &mut Vec<IncompleteSiteKey>,
) -> FunctionCfg {
    let fn_scope = resolver.push_scope(Some(mod_scope), false, Some(callable));
    let kids = ast.child_ids(fn_id);

    // Extract function name and parameter list from the `DeclFn` inside `function_definition`.
    let mut fn_name = None;
    let mut params_node = None;
    let mut body_node = None;
    for &kid in kids {
        if ast.node(kid).kind == AstNodeKind::Block {
            body_node = Some(kid);
        } else if let Some((name, pnode)) = find_fn_declarator(ast, kid) {
            fn_name = name;
            params_node = pnode;
        }
    }

    // The parameters of an old-style definition, `void f(s) char *s; {}`.
    let declarations = kids.iter().filter(|&&kid| is_declaration(ast, kid));
    for name in declarations.flat_map(|&kid| declared_names(ast, kid)) {
        resolver.define_local(fn_scope, name);
    }
    let mut param_syms = Vec::new();
    if let Some(pnode) = params_node {
        for param in declared_params(ast, pnode) {
            let name = param.and_then(|param| extract_declarator_ident(ast, param, true));
            param_syms.push(match name {
                Some(name) => resolver.define_local(fn_scope, name),
                None => resolver.define_unnamed(fn_scope),
            });
        }
    }
    resolver
        .symbols
        .callable_params
        .insert(callable, param_syms.clone());

    let mut builder = CCfgBuilder::new(
        ast,
        file_id,
        callable,
        fn_name,
        ast.origin_span(fn_id),
        Some(fn_id),
        param_syms,
        fn_scope,
        global_fn_ptrs.clone(),
        global_vars,
        functions,
        resolver,
        incomplete,
    );

    if let Some(body) = body_node {
        let stmts = ast.child_ids(body).to_vec();
        builder.lower_block_stmts(&stmts);
    }

    builder.finish()
}

pub(crate) fn find_fn_declarator(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> Option<(Option<String>, Option<AstNodeId>)> {
    let node = ast.node(id);
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
    {
        let kids = ast.child_ids(id);
        let name = kids
            .first()
            .and_then(|&c| extract_declarator_ident(ast, c, false))
            .map(|nid| ast.node_text(nid).to_string());
        let params = kids
            .iter()
            .copied()
            .find(|&c| ast.node(c).kind == AstNodeKind::Parameters);
        return Some((name, params));
    }
    if node.kind == AstNodeKind::Container
        && matches!(
            node.detail,
            AstNodeDetail::Container(ContainerKind::DeclPointer | ContainerKind::DeclParen)
        )
    {
        for &c in ast.child_ids(id) {
            if let Some(found) = find_fn_declarator(ast, c) {
                return Some(found);
            }
        }
    }
    None
}

/// Extracts the declared variable/parameter identifier from a C declarator subtree.
///
/// When `skip_type_prefix` is true (`declaration` / `parameter_declaration`), skips leading
/// type identifiers (`char`, `int`, `MyType`) and extracts the declarator name.
fn extract_declarator_ident(
    ast: &NormalizedAst,
    id: AstNodeId,
    skip_type_prefix: bool,
) -> Option<AstNodeId> {
    let node = ast.node(id);
    match node.kind {
        AstNodeKind::Identifier => Some(id),
        AstNodeKind::Parameter => {
            // A type and, if it has a name, a declarator.
            let declarator = declaration_parts(ast, id).nth(1)?;
            extract_declarator_ident(ast, declarator, false)
        }
        AstNodeKind::Container => {
            if node.detail == AstNodeDetail::Container(ContainerKind::DeclFn) {
                // `void (*fn)(char *)`: declarator name is inside the first child (NOT the parameter list).
                let first = ast.child_ids(id).first().copied()?;
                return extract_declarator_ident(ast, first, false);
            }
            if node.detail == AstNodeDetail::Container(ContainerKind::DeclArray) {
                let first = ast.child_ids(id).first().copied()?;
                return extract_declarator_ident(ast, first, false);
            }
            let kids = ast.child_ids(id);
            if skip_type_prefix {
                let last = kids.last().copied()?;
                extract_declarator_ident(ast, last, false)
            } else {
                for &c in kids {
                    if ast.node(c).kind != AstNodeKind::Operator
                        && let Some(found) = extract_declarator_ident(ast, c, false)
                    {
                        return Some(found);
                    }
                }
                None
            }
        }
        _ => None,
    }
}

fn extract_fn_ptr_init_target(ast: &NormalizedAst, rhs_node: AstNodeId) -> Option<String> {
    match ast.node(rhs_node).kind {
        AstNodeKind::Identifier => Some(ast.node_text(rhs_node).to_string()),
        AstNodeKind::UnaryOp if ast.op_text(rhs_node) == "&" => {
            let &inner = ast.child_ids(rhs_node).first()?;
            if ast.node(inner).kind == AstNodeKind::Identifier {
                Some(ast.node_text(inner).to_string())
            } else {
                None
            }
        }
        AstNodeKind::Cast => {
            let &val = ast.child_ids(rhs_node).last()?;
            extract_fn_ptr_init_target(ast, val)
        }
        _ => None,
    }
}

/// Returns true when `id` is a function-pointer declarator (`(*name)(...)`), not a plain prototype.
fn is_fn_ptr_declarator_node(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let node = ast.node(id);
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
    {
        return ast.child_ids(id).first().is_some_and(|&first| {
            let n = ast.node(first);
            n.kind == AstNodeKind::Container
                && n.detail == AstNodeDetail::Container(ContainerKind::DeclParen)
        });
    }
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::DeclPointer)
    {
        return ast
            .child_ids(id)
            .iter()
            .any(|&c| is_fn_ptr_declarator_node(ast, c));
    }
    false
}

fn collect_decl_symbols(
    ast: &NormalizedAst,
    decl_id: AstNodeId,
    scope: ScopeId,
    resolver: &mut CSymbolResolver<'_>,
    global_fn_ptrs: &mut FxHashMap<FnPtrKey, Vec<String>>,
    global_vars: &mut FxHashSet<String>,
) {
    let kids: Vec<AstNodeId> = ast
        .child_ids(decl_id)
        .iter()
        .copied()
        .filter(|&c| ast.node(c).kind != AstNodeKind::Operator)
        .collect();
    if kids.len() < 2 {
        return;
    }
    // Skip type specifier at index 0 (or struct/union specifier).
    for &item in &kids[1..] {
        let node = ast.node(item);
        if node.kind == AstNodeKind::Assign {
            let ak = ast.child_ids(item);
            if let Some(&lhs) = ak.first()
                && let Some(ident) = extract_declarator_ident(ast, lhs, false)
            {
                let var_name = ast.node_text(ident).to_string();
                let sym = resolver.define_local(scope, ident);
                global_vars.insert(var_name);
                if let Some(&rhs) = ak.get(1)
                    && let Some(target) = extract_fn_ptr_init_target(ast, rhs)
                    && !global_vars.contains(&target)
                {
                    let key = FnPtrKey {
                        base: VarBase::Global(sym),
                        offsets: Vec::new(),
                    };
                    global_fn_ptrs.insert(key, vec![target]);
                }
            }
        } else if node.kind == AstNodeKind::Container
            && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
            && !is_fn_ptr_declarator_node(ast, item)
        {
            // Plain function prototype declaration (`int foo(char *);`) — don't shadow as variable.
            continue;
        } else if let Some(ident) = extract_declarator_ident(ast, item, false) {
            let var_name = ast.node_text(ident).to_string();
            resolver.define_local(scope, ident);
            global_vars.insert(var_name);
        }
    }
}

struct CScopeFrame {
    locals: FxHashMap<String, SymbolId>,
}

struct CSymbolResolver<'a> {
    ast: &'a NormalizedAst,
    symbols: FileSymbols,
    frames: Vec<CScopeFrame>,
    module_scope: ScopeId,
    pointees: Pointees<'a>,
}

impl<'a> CSymbolResolver<'a> {
    fn new(ast: &'a NormalizedAst) -> Self {
        Self {
            ast,
            symbols: FileSymbols::default(),
            frames: Vec::new(),
            module_scope: ScopeId(0),
            pointees: Pointees::new(ast),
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
        self.frames.push(CScopeFrame {
            locals: FxHashMap::default(),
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
        self.pointees.declare(id, ident_node);
        id
    }

    /// A variable without a name, such as a parameter that has none.
    fn define_unnamed(&mut self, scope: ScopeId) -> SymbolId {
        let id = SymbolId(self.symbols.symbols.len() as u32);
        self.symbols.symbols.push(SymbolInfo {
            name: "(unnamed)".to_string(),
            scope,
            is_global: false,
            def_span: ByteSpan::new(0, 0),
        });
        id
    }

    fn is_non_module_local(&self, scope: ScopeId, name: &str) -> bool {
        let mut cur = Some(scope);
        while let Some(sc) = cur {
            if self.symbols.scopes[sc.0 as usize].is_module {
                break;
            }
            if self.frames[sc.0 as usize].locals.contains_key(name) {
                return true;
            }
            cur = self.symbols.scopes[sc.0 as usize].parent;
        }
        false
    }

    fn resolve_name(&mut self, scope: ScopeId, ident_node: AstNodeId) -> (SymbolId, VarBase) {
        let name = self.ast.node_text(ident_node);
        let mut cur = Some(scope);
        while let Some(sc) = cur {
            if let Some(&sym) = self.frames[sc.0 as usize].locals.get(name) {
                self.symbols.node_symbols.insert(ident_node, sym);
                let base = if self.symbols.scopes[sc.0 as usize].is_module {
                    VarBase::Global(sym)
                } else {
                    VarBase::Local(sym)
                };
                return (sym, base);
            }
            cur = self.symbols.scopes[sc.0 as usize].parent;
        }
        let sym = self.define_local(self.module_scope, ident_node);
        (sym, VarBase::Global(sym))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct FnPtrKey {
    base: VarBase,
    offsets: Vec<LvalOffset>,
}

#[derive(Copy, Clone)]
struct LoopTargets {
    continue_bb: Option<BasicBlockId>,
    break_bb: BasicBlockId,
}

/// What `p` stands for after `p = &x`.
#[derive(Clone)]
struct Alias {
    place: Lval,
    /// Whether it was `p = (char *)&x`, so that `*p` is only a part of `x`.
    is_cast: bool,
}

struct CCfgBuilder<'a, 'r> {
    ast: &'a NormalizedAst,
    file_id: FileId,
    callable: CallableId,
    name: Option<String>,
    origin: OriginSpan,
    origin_ast: Option<AstNodeId>,
    params: Vec<SymbolId>,
    scope: ScopeId,
    resolver: &'r mut CSymbolResolver<'a>,
    incomplete: &'r mut Vec<IncompleteSiteKey>,
    blocks: Vec<BasicBlock>,
    edges: Vec<(BasicBlockId, BasicBlockId, EdgeKind)>,
    current_bb: BasicBlockId,
    terminated: bool,
    exit_bb: BasicBlockId,
    next_instr_id: u32,
    next_temp_id: u32,
    loop_stack: Vec<LoopTargets>,
    label_blocks: FxHashMap<String, BasicBlockId>,
    /// Local direct/struct-field function-pointer bindings (may-target list per lval).
    fn_ptrs: FxHashMap<FnPtrKey, Vec<String>>,
    /// Declared file-scope global variables (including unbound global function-pointer vars).
    global_vars: &'r FxHashSet<String>,
    /// The functions that the file defines.
    functions: &'r FxHashSet<String>,
    /// Local address-of aliases (`p = &x`).
    addr_of: FxHashMap<VarBase, Alias>,
    /// The aliases that were followed for the target of the current assignment, each with what it
    /// stands for.
    followed: Vec<(VarBase, Lval)>,
    /// What the pass over the finished graph needs.
    seen: Seen,
    indirect_call_targets: BTreeMap<IlNodeId, Vec<String>>,
    written_through: std::collections::BTreeSet<SymbolId>,
    unreached: Vec<ByteSpan>,
    /// What becomes [`FunctionCfg::indexes`].
    indexes: FxHashMap<AstNodeId, Vec<Rval>>,
}

impl<'a, 'r> CCfgBuilder<'a, 'r> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ast: &'a NormalizedAst,
        file_id: FileId,
        callable: CallableId,
        name: Option<String>,
        origin: OriginSpan,
        origin_ast: Option<AstNodeId>,
        params: Vec<SymbolId>,
        scope: ScopeId,
        initial_fn_ptrs: FxHashMap<FnPtrKey, Vec<String>>,
        global_vars: &'r FxHashSet<String>,
        functions: &'r FxHashSet<String>,
        resolver: &'r mut CSymbolResolver<'a>,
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
            callable,
            name,
            origin,
            origin_ast,
            params,
            scope,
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
            label_blocks: FxHashMap::default(),
            fn_ptrs: initial_fn_ptrs,
            global_vars,
            functions,
            addr_of: FxHashMap::default(),
            followed: Vec::new(),
            seen: Seen::default(),
            indirect_call_targets: BTreeMap::new(),
            written_through: Default::default(),
            unreached: Vec::new(),
            indexes: Default::default(),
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
    }

    fn terminate(&mut self, term: Terminator) {
        if self.terminated {
            return;
        }
        let from = self.current_bb;
        match &term {
            Terminator::Goto(to) => {
                let kind = if to.0 <= from.0 && *to != self.exit_bb {
                    EdgeKind::BackEdge
                } else {
                    EdgeKind::Normal
                };
                self.edges.push((from, *to, kind));
            }
            Terminator::Branch {
                then_bb, else_bb, ..
            } => {
                self.edges.push((from, *then_bb, EdgeKind::BranchTrue));
                self.edges.push((from, *else_bb, EdgeKind::BranchFalse));
            }
            Terminator::Return(_) => self.edges.push((from, self.exit_bb, EdgeKind::Normal)),
            Terminator::Throw(_) => self.edges.push((from, self.exit_bb, EdgeKind::Exception)),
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

    /// Returns the resolved original UTF-8 [`OriginSpan`] (including macro `ExpansionId`)
    /// directly via `SpanMap` (ADR 0004).
    #[inline]
    fn node_origin(&self, id: AstNodeId) -> OriginSpan {
        self.ast.origin_span(id)
    }

    fn record_incomplete(&mut self, span: octo_core::ByteSpan, code: IncompleteCode) {
        let orig = self.ast.resolve_origin(span);
        self.incomplete
            .push(IncompleteSiteKey::new(orig.file, orig.range, code, None));
    }

    fn push_instr(
        &mut self,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
        is_statement_step: bool,
        is_synthetic: bool,
        kind: IlInstrKind,
    ) -> IlNodeId {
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
        id
    }

    fn get_or_create_label_bb(&mut self, label: &str) -> BasicBlockId {
        if let Some(&bb) = self.label_blocks.get(label) {
            return bb;
        }
        let bb = self.new_block();
        self.label_blocks.insert(label.to_string(), bb);
        bb
    }

    fn finish(mut self) -> FunctionCfg {
        if !self.terminated {
            self.terminate(Terminator::Return(None));
        }
        let (live_out_words, live_out) = crate::python_cfg::compute_temp_liveness(
            &self.blocks,
            &self.edges,
            self.next_temp_id,
            &self.indexes,
        );
        let mut cfg = FunctionCfg {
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
            indirect_call_targets: self.indirect_call_targets,
            full_names: Default::default(),
            one_value_calls: Default::default(),
            chain_bases: Default::default(),
            indexes: self.indexes,
            staged: Default::default(),
            changed_since_base: Default::default(),
            second_names: Default::default(),
            pointees: Default::default(),
            written_deeper: Default::default(),
            address_args: Default::default(),
            whole_args: Default::default(),
            imported_receivers: Default::default(),
            written_through: self.written_through,
            unfollowed: Default::default(),
            nesting: Default::default(),
            unreached: self.unreached,
        };
        let (resolver, scope) = (self.resolver, self.scope);
        let mut new_variable = || resolver.define_unnamed(scope);
        let next_id = &mut self.next_instr_id;
        keep_if_uncertain(self.ast, &mut cfg, &self.seen, next_id, &mut new_variable);
        cfg
    }

    /// Whether `name` is a variable here, local or global.
    fn is_variable(&self, name: &str) -> bool {
        self.resolver.is_non_module_local(self.scope, name) || self.global_vars.contains(name)
    }

    fn lower_block_stmts(&mut self, stmts: &[AstNodeId]) {
        for &stmt in stmts {
            // After an unconditional jump (`goto`/`return`/`break`), skip unreachable non-label
            // statements but NEVER abandon subsequent reachable labels in the same block or nested blocks.
            if self.terminated {
                if starts_with_label(self.ast, stmt) {
                    self.lower_stmt(stmt);
                } else if contains_label(self.ast, stmt) {
                    self.lower_reachable_labels_in(stmt);
                } else {
                    self.unreached.push(self.ast.node(stmt).span);
                }
                continue;
            }
            self.lower_stmt(stmt);
        }
    }

    fn lower_reachable_labels_in(&mut self, id: AstNodeId) {
        let node = self.ast.node(id);
        if node.kind == AstNodeKind::Label {
            self.lower_stmt(id);
            return;
        }
        let kids = self.ast.child_ids(id).to_vec();
        for k in kids {
            if self.terminated {
                if starts_with_label(self.ast, k) {
                    self.lower_stmt(k);
                } else if contains_label(self.ast, k) {
                    self.lower_reachable_labels_in(k);
                } else {
                    self.unreached.push(self.ast.node(k).span);
                }
            } else {
                self.lower_stmt(k);
            }
        }
    }

    fn lower_stmt(&mut self, id: AstNodeId) {
        let node = self.ast.node(id);
        let origin = self.node_origin(id);

        match node.kind {
            AstNodeKind::Block | AstNodeKind::Module => {
                let kids = self.ast.child_ids(id).to_vec();
                self.lower_block_stmts(&kids);
            }
            AstNodeKind::Declaration => self.lower_declaration(id),
            AstNodeKind::Assign => {
                let _ = self.lower_assign_expr(id, false);
            }
            AstNodeKind::AugAssign => match *self.ast.child_ids(id) {
                [_, _] => {
                    let _ = self.lower_assign_expr(id, false);
                }
                // `x++`
                [place] => {
                    if let Some(dst) = self.lower_lval(place) {
                        self.push_step(id, dst);
                    }
                }
                _ => {}
            },
            AstNodeKind::ExprStmt => {
                let kids = self.ast.child_ids(id).to_vec();
                for k in kids {
                    let _ = self.lower_expr(k);
                }
            }
            AstNodeKind::Return => {
                let kids = self.ast.child_ids(id).to_vec();
                let rv = kids.first().map(|&k| self.lower_expr(k));
                self.terminate(Terminator::Return(rv.map(Box::new)));
            }
            AstNodeKind::Goto => {
                if let Some(&label_node) = self.ast.child_ids(id).first() {
                    let label_name = self.ast.node_text(label_node).to_string();
                    let target_bb = self.get_or_create_label_bb(&label_name);
                    self.terminate(Terminator::Goto(target_bb));
                }
            }
            AstNodeKind::Label => {
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&label_node) = kids.first() {
                    let label_name = self.ast.node_text(label_node).to_string();
                    let lbl_bb = self.get_or_create_label_bb(&label_name);
                    if !self.terminated {
                        self.terminate(Terminator::Goto(lbl_bb));
                    }
                    self.switch_to(lbl_bb);
                    for &rest in &kids[1..] {
                        self.lower_stmt(rest);
                    }
                }
            }
            AstNodeKind::ControlJump => match node.detail {
                AstNodeDetail::Jump(JumpKind::Break) => {
                    if let Some(target) = self.loop_stack.last().copied() {
                        self.terminate(Terminator::Goto(target.break_bb));
                    }
                }
                AstNodeDetail::Jump(JumpKind::Continue) => {
                    if let Some(target) = self.loop_stack.iter().rev().find_map(|t| t.continue_bb) {
                        self.terminate(Terminator::Goto(target));
                    }
                }
                _ => {}
            },
            AstNodeKind::If => self.lower_if(id),
            AstNodeKind::Loop => match node.detail {
                AstNodeDetail::Loop(LoopKind::For) => self.lower_for(id),
                AstNodeDetail::Loop(LoopKind::While) => self.lower_while(id),
                AstNodeDetail::Loop(LoopKind::DoWhile) => self.lower_do_while(id),
                _ => {}
            },
            AstNodeKind::Switch => self.lower_switch(id),
            AstNodeKind::Case => {
                // Standalone nested case arm: lower body statements sequentially.
                let kids = self.ast.child_ids(id).to_vec();
                let start = if node.detail == AstNodeDetail::Clause(ClauseKind::Case) {
                    1
                } else {
                    0
                };
                if start < kids.len() {
                    self.lower_block_stmts(&kids[start..]);
                }
            }
            AstNodeKind::Opaque(code) => {
                self.record_incomplete(node.span, code);
                let kids = self.ast.child_ids(id).to_vec();
                let inputs: Vec<Rval> = kids.iter().map(|&k| self.lower_expr(k)).collect();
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
                let _ = self.lower_expr(id);
            }
        }
    }

    /// Adds that `id`, which is `dst++` or the like, changes `dst`.
    fn push_step(&mut self, id: AstNodeId, dst: Lval) {
        let origin = self.node_origin(id);
        let one = Rval::new(None, origin, RvalKind::Literal);
        let src = joined(self.ast, id, &dst, one);
        let step = IlInstrKind::Assign { dst, src };
        self.push_instr(Some(id), origin, false, false, step);
    }

    fn lower_declaration(&mut self, decl_id: AstNodeId) {
        let kids: Vec<AstNodeId> = self
            .ast
            .child_ids(decl_id)
            .iter()
            .copied()
            .filter(|&c| self.ast.node(c).kind != AstNodeKind::Operator)
            .collect();
        if kids.len() < 2 {
            return;
        }
        for &item in &kids[1..] {
            let item_node = self.ast.node(item);
            if item_node.kind == AstNodeKind::Assign {
                let ak = self.ast.child_ids(item).to_vec();
                if ak.len() == 2 {
                    let Some(ident) = extract_declarator_ident(self.ast, ak[0], false) else {
                        continue;
                    };
                    let sym = self.resolver.define_local(self.scope, ident);
                    let dst = Lval::local(sym, Some(ident), self.node_origin(ident));
                    let rhs_node = ak[1];
                    self.track_assignment_side_effects(&dst, rhs_node);
                    let src = self.lower_expr(rhs_node);
                    let write = self.push_instr(
                        Some(item),
                        self.node_origin(item),
                        true,
                        false,
                        IlInstrKind::Assign { dst, src },
                    );
                    self.see_copy(write, rhs_node);
                }
            } else if item_node.kind == AstNodeKind::Container
                && item_node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
            {
                // Prototype declaration — ignore.
            } else if let Some(ident) = extract_declarator_ident(self.ast, item, false) {
                self.resolver.define_local(self.scope, ident);
            }
        }
    }

    fn lower_assign_expr(&mut self, id: AstNodeId, need_val: bool) -> Option<Rval> {
        let kids = self.ast.child_ids(id).to_vec();
        if kids.len() < 2 {
            return None;
        }
        let origin = self.node_origin(id);
        let rhs_node = kids[1];
        let rhs_val = self.lower_expr(rhs_node);
        // `*p++ = v` also moves `p`.
        if let Some(&pointer) = self.ast.child_ids(kids[0]).first()
            && let pointer = without_casts(self.ast, pointer)
            && self.ast.node(pointer).kind == AstNodeKind::AugAssign
        {
            self.lower_expr(pointer);
        }
        let around = std::mem::take(&mut self.followed);
        let target = self.lower_target(kids[0], rhs_node);
        let followed = std::mem::replace(&mut self.followed, around);
        let Some((dst, is_part)) = target else {
            let lost = not_followed(rhs_val.clone());
            self.push_instr(None, origin, false, true, lost);
            return Some(rhs_val);
        };
        self.written_through
            .extend(written_through(self.ast, kids[0], &dst));
        let is_plain = self.ast.node(id).kind == AstNodeKind::Assign;
        if is_plain {
            self.track_assignment_side_effects(&dst, rhs_node);
        }
        let src = if is_part || !is_plain {
            joined(self.ast, id, &dst, rhs_val.clone())
        } else {
            rhs_val.clone()
        };
        // The value of `*p = v` is `v`, which is only a part of what is now in `dst`.
        let val = match need_val {
            true if is_part && is_plain => Some(rhs_val),
            true => Some(Rval::new(Some(id), origin, RvalKind::Var(dst.clone()))),
            false => None,
        };
        let write = IlInstrKind::Assign { dst, src };
        let write = self.push_instr(Some(id), origin, true, false, write);
        if is_plain && !is_part && !followed.is_empty() {
            self.seen.writes.insert(write, followed);
        }
        if is_plain {
            self.see_copy(write, rhs_node);
        }
        val
    }

    /// Notes that the instruction `write` assigns `value`, if that is `q` or `&*q`.
    fn see_copy(&mut self, write: IlNodeId, value: AstNodeId) {
        if let Some(q) = copied_variable(self.ast, value) {
            let (_, q) = self.resolver.resolve_name(self.scope, q);
            self.seen.copies.insert(write, q);
        }
    }

    /// The place that an assignment of `value` to `target` writes to, and whether what was there
    /// stays, because only a part of it is written.
    fn lower_target(&mut self, target: AstNodeId, value: AstNodeId) -> Option<(Lval, bool)> {
        let ast = self.ast;
        let pointee_of = |pointer| {
            let pointer = self.lower_lval(pointer)?;
            self.resolver.pointees.of(&pointer)
        };
        let Some(pointer) = partly_written(ast, target, value, pointee_of) else {
            return Some((self.lower_lval(target)?, false));
        };
        let place = self.lower_lval(pointer)?;
        let Some(alias) = self.follow_alias(pointer, &place) else {
            return Some((place, true));
        };
        // With `char c, *p = &c;`, `*p = v` replaces all of `c`.
        let is_all = ast.node(pointer).parent == Some(target) && !alias.is_cast;
        Some((alias.place, !is_all))
    }

    /// What `pointer`, which is lowered as `place`, was bound to by `p = &x`, if it is a variable.
    fn follow_alias(&mut self, pointer: AstNodeId, place: &Lval) -> Option<Alias> {
        let is_address = is_unary(self.ast, without_casts(self.ast, pointer), "&");
        let is_variable = place.offsets.is_empty() && !is_address;
        let alias = self.addr_of.get(&place.base).filter(|_| is_variable)?;
        self.followed.push((place.base, alias.place.clone()));
        Some(alias.clone())
    }

    /// The place `*pointer`: `x` for `&x` and for a variable that was bound to it by `p = &x`.
    fn pointed_to(&mut self, pointer: AstNodeId) -> Option<Lval> {
        let place = self.lower_lval(pointer)?;
        let alias = self.follow_alias(pointer, &place);
        Some(alias.map_or(place, |alias| alias.place))
    }

    /// Tracks local direct/struct-field function-pointer bindings and `&x` address-of aliases.
    fn track_assignment_side_effects(&mut self, dst: &Lval, rhs_node: AstNodeId) {
        let fp_key = FnPtrKey {
            base: dst.base,
            offsets: dst.offsets.clone(),
        };
        let rhs_kind = self.ast.node(rhs_node).kind;
        match rhs_kind {
            AstNodeKind::Identifier => {
                if let Some(existing) = self.resolve_fn_ptr_targets(rhs_node) {
                    self.fn_ptrs.insert(fp_key, existing);
                } else {
                    let name = self.ast.node_text(rhs_node).to_string();
                    if self.is_variable(&name) {
                        // Assigning an unbound local/param or global variable (e.g. `cb` / `g_cb`) clears any known target.
                        self.fn_ptrs.remove(&fp_key);
                    } else {
                        self.fn_ptrs.insert(fp_key, vec![name]);
                    }
                }
                self.addr_of.remove(&dst.base);
            }
            AstNodeKind::Attribute => {
                if let Some(existing) = self.resolve_fn_ptr_targets(rhs_node) {
                    self.fn_ptrs.insert(fp_key, existing);
                } else {
                    self.fn_ptrs.remove(&fp_key);
                }
                if dst.offsets.is_empty() {
                    self.addr_of.remove(&dst.base);
                }
            }
            AstNodeKind::UnaryOp if self.ast.op_text(rhs_node) == "&" => {
                if let Some(&inner) = self.ast.child_ids(rhs_node).first() {
                    if let Some(target_lval) = self.lower_lval(inner)
                        && dst.offsets.is_empty()
                    {
                        let alias = Alias {
                            place: target_lval,
                            is_cast: false,
                        };
                        self.addr_of.insert(dst.base, alias);
                    }
                    if self.ast.node(inner).kind == AstNodeKind::Identifier {
                        let name = self.ast.node_text(inner).to_string();
                        if !self.is_variable(&name) {
                            // `&sink_fn` / `&helper` is a function pointer binding in C.
                            self.fn_ptrs.insert(fp_key, vec![name]);
                        }
                    }
                }
            }
            AstNodeKind::Cast => {
                // `(fn_t)sink` or `(void (*)(char *))sink`
                if let Some(&val) = self.ast.child_ids(rhs_node).last() {
                    self.track_assignment_side_effects(dst, val);
                    if is_cast_to_characters(self.ast, rhs_node)
                        && let Some(alias) = self.addr_of.get_mut(&dst.base)
                    {
                        alias.is_cast = true;
                    }
                }
            }
            // `c ? f : g` calls either, if both are known, and `c ? f : 0` calls `f`.
            AstNodeKind::Conditional => {
                let before = self.fn_ptrs.clone();
                // There are none if a limit cut them off.
                let values = self.ast.child_ids(rhs_node).iter().skip(1).copied();
                let is_literal = |id| self.ast.node(id).kind == AstNodeKind::Literal;
                let values: Vec<_> = values.filter(|&value| !is_literal(value)).collect();
                let mut targets = Vec::new();
                for value in values {
                    self.fn_ptrs.clone_from(&before);
                    self.track_assignment_side_effects(dst, value);
                    targets.push(self.fn_ptrs.remove(&fp_key));
                }
                self.fn_ptrs.remove(&fp_key);
                if let Some(known) = targets.into_iter().collect::<Option<Vec<_>>>()
                    && !known.is_empty()
                {
                    self.fn_ptrs.insert(fp_key, known.concat());
                }
                if dst.offsets.is_empty() {
                    self.addr_of.remove(&dst.base);
                }
            }
            _ => {
                // Strong overwrite clears any previous fn-ptr / alias binding on straight-line path.
                self.fn_ptrs.remove(&fp_key);
                if dst.offsets.is_empty() {
                    self.addr_of.remove(&dst.base);
                }
            }
        }
    }

    fn lower_if(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let then_bb = self.new_block();
        let has_else = kids.len() >= 3;
        let else_bb = self.new_block();
        let join_bb = if has_else { self.new_block() } else { else_bb };

        self.lower_condition(kids[0], then_bb, else_bb);
        let saved_fp = self.fn_ptrs.clone();

        self.switch_to(then_bb);
        self.lower_stmt(kids[1]);
        let then_terminated = self.terminated;
        let then_fp = self.fn_ptrs.clone();
        if !self.terminated {
            self.terminate(Terminator::Goto(join_bb));
        }

        self.fn_ptrs = saved_fp;
        if has_else {
            self.switch_to(else_bb);
            let else_node = kids[2];
            if self.ast.node(else_node).kind == AstNodeKind::Else {
                let ek = self.ast.child_ids(else_node).to_vec();
                for e in ek {
                    self.lower_stmt(e);
                }
            } else {
                self.lower_stmt(else_node);
            }
            let else_terminated = self.terminated;
            let else_fp = self.fn_ptrs.clone();
            if !self.terminated {
                self.terminate(Terminator::Goto(join_bb));
            }
            // Join reachable branch function-pointer bindings (may-taint semantics!).
            self.fn_ptrs = match (then_terminated, else_terminated) {
                (false, false) => merge_fn_ptrs(&then_fp, &else_fp),
                (false, true) => then_fp,
                (true, false) => else_fp,
                (true, true) => merge_fn_ptrs(&then_fp, &else_fp),
            };
        } else if !then_terminated {
            self.fn_ptrs = merge_fn_ptrs(&self.fn_ptrs, &then_fp);
        }

        self.switch_to(join_bb);
    }

    fn lower_for(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        if kids.len() < 4 {
            return;
        }
        let (init_id, cond_id, update_id, body_id) = (kids[0], kids[1], kids[2], kids[3]);
        if !is_pass_placeholder(self.ast, init_id) {
            self.lower_stmt(init_id);
        }

        let cond_bb = self.new_block();
        let body_bb = self.new_block();
        let update_bb = self.new_block();
        let after_bb = self.new_block();

        self.terminate(Terminator::Goto(cond_bb));

        self.switch_to(cond_bb);
        if is_pass_placeholder(self.ast, cond_id) {
            self.terminate(Terminator::Goto(body_bb));
        } else {
            self.lower_condition(cond_id, body_bb, after_bb);
        }

        self.loop_stack.push(LoopTargets {
            continue_bb: Some(update_bb),
            break_bb: after_bb,
        });
        self.switch_to(body_bb);
        self.lower_stmt(body_id);
        if !self.terminated {
            self.terminate(Terminator::Goto(update_bb));
        }
        self.loop_stack.pop();

        self.switch_to(update_bb);
        if !is_pass_placeholder(self.ast, update_id) {
            let _ = self.lower_expr(update_id);
        }
        if !self.terminated {
            self.emit_back_edge(cond_bb);
        }

        self.switch_to(after_bb);
    }

    fn lower_while(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let cond_bb = self.new_block();
        let body_bb = self.new_block();
        let after_bb = self.new_block();

        self.terminate(Terminator::Goto(cond_bb));

        self.switch_to(cond_bb);
        self.lower_condition(kids[0], body_bb, after_bb);

        self.loop_stack.push(LoopTargets {
            continue_bb: Some(cond_bb),
            break_bb: after_bb,
        });
        self.switch_to(body_bb);
        self.lower_stmt(kids[1]);
        if !self.terminated {
            self.emit_back_edge(cond_bb);
        }
        self.loop_stack.pop();

        self.switch_to(after_bb);
    }

    fn lower_do_while(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let body_bb = self.new_block();
        let cond_bb = self.new_block();
        let after_bb = self.new_block();

        self.terminate(Terminator::Goto(body_bb));

        self.loop_stack.push(LoopTargets {
            continue_bb: Some(cond_bb),
            break_bb: after_bb,
        });
        self.switch_to(body_bb);
        self.lower_stmt(kids[0]);
        if !self.terminated {
            self.terminate(Terminator::Goto(cond_bb));
        }
        self.loop_stack.pop();

        self.switch_to(cond_bb);
        self.lower_condition(kids[1], body_bb, after_bb);

        self.switch_to(after_bb);
    }

    /// Lowers C `switch` preserving **implicit fallthrough** between consecutive `case`/`default` arms
    /// and routing `break` to `after_bb`.
    fn lower_switch(&mut self, id: AstNodeId) {
        let kids = self.ast.child_ids(id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let cond_val = self.lower_expr(kids[0]);
        let body = kids[1];
        let body_stmts = if self.ast.node(body).kind == AstNodeKind::Block {
            self.ast.child_ids(body).to_vec()
        } else {
            vec![body]
        };

        let after_bb = self.new_block();
        let mut arm_blocks: Vec<(bool, AstNodeId, BasicBlockId)> = Vec::new();
        let mut default_bb: Option<BasicBlockId> = None;

        for &stmt in &body_stmts {
            let snode = self.ast.node(stmt);
            if snode.kind == AstNodeKind::Case {
                let is_default = snode.detail == AstNodeDetail::Clause(ClauseKind::Default);
                let bb = self.new_block();
                if is_default {
                    default_bb = Some(bb);
                }
                arm_blocks.push((is_default, stmt, bb));
            }
        }

        if arm_blocks.is_empty() {
            self.terminate(Terminator::Goto(after_bb));
            self.switch_to(after_bb);
            return;
        }

        // Dispatch chain: branch to each non-default `case`, falling through to `default` or `after_bb`.
        let fallback_bb = default_bb.unwrap_or(after_bb);
        let case_arms: Vec<BasicBlockId> = arm_blocks
            .iter()
            .filter(|(is_def, _, _)| !*is_def)
            .map(|(_, _, bb)| *bb)
            .collect();

        if case_arms.is_empty() {
            self.terminate(Terminator::Goto(fallback_bb));
        } else {
            for (idx, &case_bb) in case_arms.iter().enumerate() {
                let next_check = if idx + 1 == case_arms.len() {
                    fallback_bb
                } else {
                    self.new_block()
                };
                self.terminate(Terminator::Branch {
                    cond: Box::new(cond_val.clone()),
                    then_bb: case_bb,
                    else_bb: next_check,
                });
                if idx + 1 < case_arms.len() {
                    self.switch_to(next_check);
                }
            }
        }

        // Lower each case arm in source order; non-terminated arms fall through to the next arm!
        self.loop_stack.push(LoopTargets {
            continue_bb: None,
            break_bb: after_bb,
        });
        let base_fp = self.fn_ptrs.clone();
        let mut merged_fp = base_fp.clone();

        for (idx, &(is_default, arm_node, arm_bb)) in arm_blocks.iter().enumerate() {
            self.fn_ptrs = base_fp.clone();
            self.switch_to(arm_bb);
            let arm_kids = self.ast.child_ids(arm_node).to_vec();
            let stmt_start = if is_default { 0 } else { 1 };
            if stmt_start < arm_kids.len() {
                self.lower_block_stmts(&arm_kids[stmt_start..]);
            }
            merged_fp = merge_fn_ptrs(&merged_fp, &self.fn_ptrs);
            if !self.terminated {
                let fallthrough_bb = arm_blocks
                    .get(idx + 1)
                    .map_or(after_bb, |(_, _, next_bb)| *next_bb);
                self.terminate(Terminator::Goto(fallthrough_bb));
            }
        }
        self.loop_stack.pop();
        self.fn_ptrs = merged_fp;
        self.switch_to(after_bb);
    }

    fn lower_lval(&mut self, id: AstNodeId) -> Option<Lval> {
        let node = self.ast.node(id);
        let origin = self.node_origin(id);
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
                if kids.len() != 2 {
                    return None;
                }
                let mut base_lval = self.lower_lval(kids[0])?;
                let field_name = self.ast.node_text(kids[1]).to_string();
                base_lval.offsets.push(LvalOffset::Field(field_name));
                base_lval.origin_ast = Some(id);
                base_lval.origin = origin;
                Some(base_lval)
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if kids.is_empty() {
                    return None;
                }
                let mut base_lval = self.lower_lval(kids[0])?;
                base_lval.offsets.push(LvalOffset::DynamicIndex);
                base_lval.origin_ast = Some(id);
                base_lval.origin = origin;
                Some(base_lval)
            }
            AstNodeKind::UnaryOp if self.ast.op_text(id) == "*" => {
                let &pointer = self.ast.child_ids(id).first()?;
                self.pointed_to(pointer)
            }
            // `(&s)->f` is `s.f`.
            AstNodeKind::UnaryOp if self.ast.op_text(id) == "&" => {
                let &inner = self.ast.child_ids(id).first()?;
                self.lower_lval(inner)
            }
            AstNodeKind::Cast => {
                let &val = self.ast.child_ids(id).last()?;
                self.lower_lval(val)
            }
            _ => None,
        }
    }

    /// Goes on in `then_bb` if the condition `id` holds, else in `else_bb`. What an operand of `&&`
    /// or `||` writes is only seen where it ran.
    fn lower_condition(&mut self, id: AstNodeId, then_bb: BasicBlockId, else_bb: BasicBlockId) {
        match Condition::of(self.ast, id) {
            Condition::And(a, b) => {
                let next_bb = self.new_block();
                self.lower_condition(a, next_bb, else_bb);
                self.switch_to(next_bb);
                self.lower_condition(b, then_bb, else_bb);
            }
            Condition::Or(a, b) => {
                let next_bb = self.new_block();
                self.lower_condition(a, then_bb, next_bb);
                self.switch_to(next_bb);
                self.lower_condition(b, then_bb, else_bb);
            }
            Condition::Not(a) => self.lower_condition(a, else_bb, then_bb),
            Condition::Value => {
                let cond = Box::new(self.lower_expr(id));
                self.terminate(Terminator::Branch {
                    cond,
                    then_bb,
                    else_bb,
                });
            }
        }
    }

    /// Lowers `cond ? a : b`, `a ?: b`, `a && b` or `a || b`. What an operand writes is only seen
    /// where it ran.
    fn lower_either(&mut self, id: AstNodeId) -> Rval {
        let origin = self.node_origin(id);
        let Some((cond, operands)) = alternatives(self.ast, id) else {
            return Rval::new(Some(id), origin, RvalKind::Literal);
        };
        let assigns_in = |it: Option<AstNodeId>| it.is_some_and(|it| assigns(self.ast, it));
        if !operands.into_iter().any(assigns_in)
            && Condition::of(self.ast, cond) == Condition::Value
        {
            let cond = self.lower_expr(cond);
            let [a, b] = operands.map(|it| it.map_or(cond.clone(), |it| self.lower_expr(it)));
            return Rval::new(Some(id), origin, RvalKind::Binary(Box::new(a), Box::new(b)));
        }
        let place = Lval::temp(self.fresh_temp(), Some(id), origin);
        let [then_bb, else_bb, join_bb] = std::array::from_fn(|_| self.new_block());
        let value = operands.contains(&None).then(|| self.lower_expr(cond));
        match &value {
            Some(cond) => self.terminate(Terminator::Branch {
                cond: Box::new(cond.clone()),
                then_bb,
                else_bb,
            }),
            None => self.lower_condition(cond, then_bb, else_bb),
        }
        let before = self.fn_ptrs.clone();
        let mut after = Vec::new();
        for (bb, operand) in [then_bb, else_bb].into_iter().zip(operands) {
            self.switch_to(bb);
            self.fn_ptrs = before.clone();
            let src = operand.map(|operand| self.lower_expr(operand));
            if let Some(src) = src.or_else(|| value.clone()) {
                let dst = place.clone();
                let step = IlInstrKind::Assign { dst, src };
                self.push_instr(Some(id), origin, false, true, step);
            }
            self.terminate(Terminator::Goto(join_bb));
            after.push(std::mem::take(&mut self.fn_ptrs));
        }
        self.fn_ptrs = merge_fn_ptrs(&after[0], &after[1]);
        self.switch_to(join_bb);
        Rval::new(Some(id), origin, RvalKind::Var(place))
    }

    fn lower_expr(&mut self, id: AstNodeId) -> Rval {
        let node = self.ast.node(id);
        let origin = self.node_origin(id);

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
                if kids.len() == 2 {
                    if let Some(lval) = self.lower_lval(id) {
                        self.lower_indexes(id);
                        return Rval::new(Some(id), origin, RvalKind::Var(lval));
                    }
                    let obj = self.lower_expr(kids[0]);
                    return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(obj)));
                }
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(lval) = self.lower_lval(id) {
                    self.lower_indexes(id);
                    return Rval::new(Some(id), origin, RvalKind::Var(lval));
                }
                let items: Vec<Rval> = kids.iter().map(|&k| self.lower_expr(k)).collect();
                Rval::new(Some(id), origin, RvalKind::Container(items))
            }
            AstNodeKind::Cast => {
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&val) = kids.last() {
                    return self.lower_expr(val);
                }
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            AstNodeKind::UnaryOp => {
                if let Some(inputs) = type_property_inputs(self.ast, id) {
                    if inputs.is_empty() {
                        return Rval::new(Some(id), origin, RvalKind::Literal);
                    }
                    let inputs = inputs.iter().map(|&k| self.lower_expr(k)).collect();
                    return Rval::new(Some(id), origin, RvalKind::Container(inputs));
                }
                let op = self.ast.op_text(id).to_string();
                let kids = self.ast.child_ids(id).to_vec();
                if op == "*"
                    && let Some(&inner) = kids.first()
                {
                    // `*&x` is `x`.
                    if self.ast.node(inner).kind == AstNodeKind::UnaryOp
                        && self.ast.op_text(inner) == "&"
                        && let Some(&place) = self.ast.child_ids(inner).first()
                    {
                        return self.lower_expr(place);
                    }
                    if let Some(lval) = self.lower_lval(id) {
                        self.lower_indexes(id);
                        return Rval::new(Some(id), origin, RvalKind::Var(lval));
                    }
                    let rv = self.lower_expr(inner);
                    return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(rv)));
                }
                if op == "&"
                    && let Some(&inner) = kids.first()
                {
                    let rv = self.lower_expr(inner);
                    return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(rv)));
                }
                if let Some(&inner) = kids.first() {
                    let rv = self.lower_expr(inner);
                    return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(rv)));
                }
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            AstNodeKind::BinaryOp => {
                let kids = self.ast.child_ids(id).to_vec();
                if alternatives(self.ast, id).is_some() {
                    return self.lower_either(id);
                }
                if kids.len() == 2 {
                    let l = self.lower_expr(kids[0]);
                    let r = self.lower_expr(kids[1]);
                    return Rval::new(Some(id), origin, RvalKind::Binary(Box::new(l), Box::new(r)));
                }
                let items: Vec<Rval> = kids.iter().map(|&k| self.lower_expr(k)).collect();
                Rval::new(Some(id), origin, RvalKind::Container(items))
            }
            AstNodeKind::Conditional => self.lower_either(id),
            // `x++` leaves the taint of `x` as it is, but `*x` is another place.
            AstNodeKind::AugAssign if let &[place] = self.ast.child_ids(id) => {
                if let Some(dst) = self.lower_lval(place)
                    && self.addr_of.contains_key(&dst.base)
                {
                    self.push_step(id, dst);
                }
                self.lower_expr(place)
            }
            AstNodeKind::Assign | AstNodeKind::AugAssign => self
                .lower_assign_expr(id, true)
                .unwrap_or_else(|| Rval::new(Some(id), origin, RvalKind::Literal)),
            AstNodeKind::Call => self.lower_call(id),
            AstNodeKind::Container => {
                let kids = self.ast.child_ids(id).to_vec();
                let items: Vec<Rval> = kids.iter().map(|&k| self.lower_expr(k)).collect();
                Rval::new(Some(id), origin, RvalKind::Container(items))
            }
            AstNodeKind::Opaque(code) => {
                self.record_incomplete(node.span, code);
                let mut kids = self.ast.child_ids(id).to_vec();
                // Only the type of its first operand selects the value of a `_Generic`.
                if self.ast.node_text(id).starts_with("_Generic") && !kids.is_empty() {
                    kids.remove(0);
                }
                let inputs: Vec<Rval> = kids.iter().map(|&k| self.lower_expr(k)).collect();
                let tmp = self.fresh_temp();
                let dst = Lval::temp(tmp, Some(id), origin);
                self.push_instr(
                    Some(id),
                    origin,
                    false,
                    false,
                    IlInstrKind::Opaque {
                        code,
                        inputs,
                        dst: Some(dst.clone()),
                    },
                );
                Rval::new(Some(id), origin, RvalKind::Var(dst))
            }
            _ => {
                // Unmodeled C expression: emit structured `Opaque` + explicit `PrecisionTierGap` (ADR 0002).
                self.record_incomplete(node.span, IncompleteCode::UnsupportedLanguageConstruct);
                let kids = self.ast.child_ids(id).to_vec();
                let inputs: Vec<Rval> = kids.iter().map(|&k| self.lower_expr(k)).collect();
                let tmp = self.fresh_temp();
                let dst = Lval::temp(tmp, Some(id), origin);
                self.push_instr(
                    Some(id),
                    origin,
                    false,
                    false,
                    IlInstrKind::Opaque {
                        code: IncompleteCode::UnsupportedLanguageConstruct,
                        inputs,
                        dst: Some(dst.clone()),
                    },
                );
                Rval::new(Some(id), origin, RvalKind::Var(dst))
            }
        }
    }

    /// Evaluates the indexes of the elements on the way to a place that is read.
    fn lower_indexes(&mut self, place: AstNodeId) {
        for (element, index) in indexes_on_the_way(self.ast, place) {
            let index = self.lower_expr(index);
            self.indexes.entry(element).or_default().push(index);
        }
    }

    fn lower_call(&mut self, id: AstNodeId) -> Rval {
        let origin = self.node_origin(id);
        let kids = self.ast.child_ids(id).to_vec();
        let Some(&callee_id) = kids.first() else {
            return Rval::new(Some(id), origin, RvalKind::Literal);
        };

        // Check for locally bound function pointer or struct-field function pointer (`fn(x)`, `(*fn)(x)`, `ops.run(x)`, `ops->run(x)`).
        let callee_target_node = unwrap_deref(self.ast, callee_id);
        let bound_targets = self.resolve_fn_ptr_targets(callee_target_node);

        let callee = if matches!(
            self.ast.node(callee_id).kind,
            AstNodeKind::Identifier | AstNodeKind::Attribute
        ) {
            CallTarget::Direct {
                name: self.ast.node_text(callee_id).to_string(),
                origin_ast: Some(callee_id),
                origin: self.node_origin(callee_id),
            }
        } else {
            if bound_targets.is_none() {
                self.record_incomplete(
                    self.ast.node(id).span,
                    IncompleteCode::DynamicDispatchOrReflection,
                );
            }
            CallTarget::Dynamic(Box::new(self.lower_expr(callee_id)))
        };

        let mut args = Vec::with_capacity(kids.len().saturating_sub(1));
        for &arg_id in &kids[1..] {
            args.push(self.lower_expr(arg_id));
        }

        let tmp = self.fresh_temp();
        let dst = Lval::temp(tmp, Some(id), origin);
        let instr_id = self.push_instr(
            Some(id),
            origin,
            true,
            false,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(dst.clone()),
                callee,
                receiver: None,
                args,
                kwargs: Vec::new(),
            })),
        );

        if let Some(targets) = bound_targets {
            self.indirect_call_targets.insert(instr_id, targets);
        }
        // Neither a variable nor a function of this file, so the library's function if the name
        // and the number of arguments are of one.
        let name = self.ast.node_text(callee_id);
        if self.ast.node(callee_id).kind == AstNodeKind::Identifier
            && !self.is_variable(name)
            && !self.functions.contains(name)
            && vocab::only_reads(name, kids.len() - 1)
        {
            self.seen.reading_calls.insert(instr_id);
        }

        Rval::new(Some(id), origin, RvalKind::Var(dst))
    }

    fn resolve_fn_ptr_targets(&mut self, callee_node: AstNodeId) -> Option<Vec<String>> {
        let lval = self.lower_lval(callee_node)?;
        let key = FnPtrKey {
            base: lval.base,
            offsets: lval.offsets,
        };
        self.fn_ptrs.get(&key).cloned()
    }
}

/// The `q` of a value `q` or `&*q`, which is the same.
fn copied_variable(ast: &NormalizedAst, value: AstNodeId) -> Option<AstNodeId> {
    let operand = |id: AstNodeId, op| {
        let &inner = ast.child_ids(id).first()?;
        is_unary(ast, id, op).then_some(without_casts(ast, inner))
    };
    let value = without_casts(ast, value);
    let q = operand(value, "&")
        .and_then(|it| operand(it, "*"))
        .unwrap_or(value);
    (ast.node(q).kind == AstNodeKind::Identifier).then_some(q)
}

fn unwrap_deref(ast: &NormalizedAst, id: AstNodeId) -> AstNodeId {
    if ast.node(id).kind == AstNodeKind::UnaryOp
        && ast.op_text(id) == "*"
        && let Some(&inner) = ast.child_ids(id).first()
    {
        return unwrap_deref(ast, inner);
    }
    id
}

fn is_pass_placeholder(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let n = ast.node(id);
    n.kind == AstNodeKind::ControlJump && n.detail == AstNodeDetail::Jump(JumpKind::Pass)
}

fn starts_with_label(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let n = ast.node(id);
    if n.kind == AstNodeKind::Label || n.kind == AstNodeKind::Case {
        return true;
    }
    if n.kind == AstNodeKind::Block
        && let Some(&first) = ast.child_ids(id).first()
    {
        return starts_with_label(ast, first);
    }
    false
}

pub(crate) fn contains_label(ast: &NormalizedAst, id: AstNodeId) -> bool {
    if ast.node(id).kind == AstNodeKind::Label {
        return true;
    }
    ast.child_ids(id).iter().any(|&c| contains_label(ast, c))
}

fn merge_fn_ptrs(
    a: &FxHashMap<FnPtrKey, Vec<String>>,
    b: &FxHashMap<FnPtrKey, Vec<String>>,
) -> FxHashMap<FnPtrKey, Vec<String>> {
    let mut out = a.clone();
    for (k, targets) in b {
        let entry = out.entry(k.clone()).or_default();
        for t in targets {
            if !entry.contains(t) {
                entry.push(t.clone());
            }
        }
    }
    out
}
