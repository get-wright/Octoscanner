//! Standalone Python `ProgramIndex` / `LanguageIndexAdapter` per ADR 0002 and ADR 0004.
//!
//! Resolves explicit `--python-root` paths or heuristic roots (`pyproject.toml`, `setup.py`,
//! `src/`, scan root), absolute/relative imports, aliases, `__init__.py` re-exports,
//! `from m import *` honoring static `__all__`, direct calls, and methods on locally known
//! receiver classes via static C3 MRO — without ever invoking a Python interpreter.

use crate::nesting::{InnerCall, inner_call_sites, inner_calls};
use crate::python_cfg::{assignment_parts, function_params, is_annotation, param_defaults};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, CallResolution, CallSiteKey, CallSiteMeta,
    CallTarget, CallableId, FileCfgs, FileId, FileSymbols, FuncId, FuncMeta, IlInstrKind, IlNodeId,
    IncompleteCode, IncompleteSiteKey, JumpKind, LanguageId, Lval, NormalizedAst, OriginSpan,
    PathExistenceProbe, ProgramModel, Rval, RvalKind, ScopeId, SymbolId, VarBase,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Configuration options controlling Python module resolution and indexing bounds.
#[derive(Clone, Debug)]
pub struct PythonIndexConfig {
    /// Explicit Python import roots (normalized forward-slash paths relative to scan root).
    pub explicit_roots: Vec<String>,
    /// Maximum targets retained on a `PolymorphicMayTaint` call site.
    pub max_polymorphic_targets: u32,
}

impl Default for PythonIndexConfig {
    fn default() -> Self {
        Self {
            explicit_roots: Vec::new(),
            max_polymorphic_targets: octo_core::limits::MAX_POLYMORPHIC_TARGETS,
        }
    }
}

/// Filesystem-backed [`PathExistenceProbe`] rooted at a scan base directory.
#[derive(Clone, Debug)]
pub struct FsPathProbe {
    root: PathBuf,
}

impl FsPathProbe {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }
}

impl PathExistenceProbe for FsPathProbe {
    fn exists(&mut self, path: &str) -> bool {
        if path.is_empty() {
            return self.root.exists();
        }
        let mut full = self.root.clone();
        for seg in path.split('/') {
            if !seg.is_empty() && seg != "." {
                full.push(seg);
            }
        }
        full.exists()
    }
}

/// Parsed Python import statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PyImport {
    /// `import a.b as c` (`module = "a.b"`, `alias = Some("c")` or `None`).
    Module {
        module: String,
        alias: Option<String>,
    },
    /// `from <dots><module> import <name> as <alias>` or wildcard (`name == "*"`).
    From {
        level: usize,
        module: Option<String>,
        name: String,
        alias: Option<String>,
    },
}

/// Zero-offset semantic export summary for ADR 0005 Early Cutoff #1.
///
/// In-body edits that do not alter imports, `__all__`, module aliases, class
/// hierarchies, method names, or function signatures compare equal and skip
/// `ProgramIndex` / `CallGraph` rebuilds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileExportSummary {
    pub rel_path: String,
    pub language: LanguageId,
    /// `(kind_tag, module_or_name, alias_or_empty, level)` — strictly zero byte offsets.
    pub imports: Vec<(u8, String, String, usize)>,
    pub all_exports: Option<Vec<String>>,
    pub has_module_getattr: bool,
    pub module_aliases: BTreeMap<String, String>,
    /// `(class_name, base_exprs, sorted_method_names, is_decorated)`
    pub classes: Vec<(String, Vec<String>, Vec<String>, bool)>,
    /// `top_func_name -> (param_names, is_decorated)`
    pub top_funcs: BTreeMap<String, (Vec<String>, bool)>,
}

/// Lightweight per-file Python export & call-hint summary.
///
/// Extracted before dropping `NormalizedAst` to preserve ADR 0005 batch memory discipline.
#[derive(Clone, Debug)]
pub struct FileIndexSummary {
    pub file_id: FileId,
    pub rel_path: String,
    pub language: LanguageId,
    pub imports: Vec<PyImport>,
    /// Static `__all__ = [...]` / `(...)` list of exported symbol names when present.
    pub all_exports: Option<Vec<String>>,
    /// True when the module defines a top-level `def __getattr__(...)` (PEP 562).
    pub has_module_getattr: bool,
    /// Top-level `name = other` aliases (module scope simple identifier aliases).
    pub module_aliases: BTreeMap<String, String>,
    /// Classes defined in this file (indexed by local class index).
    pub classes: Vec<PyClassSummary>,
    /// Top-level class name -> local class index.
    pub top_classes: BTreeMap<String, usize>,
    /// Top-level function name -> `CallableId`.
    pub top_funcs: BTreeMap<String, CallableId>,
    /// Module variable that is assigned a lambda -> the last one, and whether it is assigned
    /// nothing else.
    pub top_lambdas: BTreeMap<String, (CallableId, bool)>,
    /// All callables (module top-level, functions, methods, nested functions) in this file.
    pub funcs: Vec<PyFuncSummary>,
    /// Site-deduplicated completeness diagnostics discovered during extraction.
    pub incomplete: Vec<IncompleteSiteKey>,
}

impl FileIndexSummary {
    /// Extracts the zero-offset [`FileExportSummary`] for ADR 0005 Early Cutoff #1.
    pub fn export_summary(&self) -> FileExportSummary {
        let imports = self
            .imports
            .iter()
            .map(|imp| match imp {
                PyImport::Module { module, alias, .. } => {
                    (0, module.clone(), alias.clone().unwrap_or_default(), 0)
                }
                PyImport::From {
                    level,
                    module,
                    name,
                    alias,
                    ..
                } => (
                    1,
                    format!("{}:{name}", module.as_deref().unwrap_or("")),
                    alias.clone().unwrap_or_default(),
                    *level,
                ),
            })
            .collect();
        let classes = self
            .classes
            .iter()
            .map(|c| {
                (
                    c.name.clone(),
                    c.bases.clone(),
                    c.methods.keys().cloned().collect(),
                    c.is_decorated,
                )
            })
            .collect();
        let func_by_cid: FxHashMap<CallableId, &PyFuncSummary> =
            self.funcs.iter().map(|f| (f.callable, f)).collect();
        let top_funcs = self
            .top_funcs
            .iter()
            .filter_map(|(name, cid)| {
                let f = func_by_cid.get(cid)?;
                Some((name.clone(), (f.param_names.clone(), f.is_decorated)))
            })
            .collect();
        FileExportSummary {
            rel_path: self.rel_path.clone(),
            language: self.language,
            imports,
            all_exports: self.all_exports.clone(),
            has_module_getattr: self.has_module_getattr,
            module_aliases: self.module_aliases.clone(),
            classes,
            top_funcs,
        }
    }

    /// Returns `true` when two summaries of the same file have identical exported interface
    /// and callable/class table structure ignoring source byte offsets, call-site `IlNodeId`s,
    /// in-body calls, local bindings, local imports, and incomplete spans.
    ///
    /// When `true` on a modified file, other files' imports and call resolutions are unaffected
    /// (ADR 0005 Early Cutoff #1), so [`PythonIndexState::patch_file_in_model`] can patch only
    /// that file's call-site entries in place without rebuilding the workspace `ProgramIndex`.
    pub fn callable_structure_eq(&self, other: &FileIndexSummary) -> bool {
        if self.export_summary() != other.export_summary()
            || self.classes.len() != other.classes.len()
            || self.top_classes != other.top_classes
            || self.top_funcs != other.top_funcs
            || self.top_lambdas != other.top_lambdas
            || self.funcs.len() != other.funcs.len()
        {
            return false;
        }
        for (a, b) in self.classes.iter().zip(other.classes.iter()) {
            if a.name != b.name
                || a.bases != b.bases
                || a.methods != b.methods
                || a.is_decorated != b.is_decorated
            {
                return false;
            }
        }
        for (a, b) in self.funcs.iter().zip(other.funcs.iter()) {
            if a.callable != b.callable
                || a.name != b.name
                || a.class_idx != b.class_idx
                || a.class_name != b.class_name
                || a.param_count != b.param_count
                || a.param_names != b.param_names
                || a.is_method != b.is_method
                || a.is_decorated != b.is_decorated
                || a.is_module != b.is_module
                || a.nested_funcs != b.nested_funcs
            {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct PyClassSummary {
    pub name: String,
    pub bases: Vec<String>,
    pub methods: BTreeMap<String, CallableId>,
    pub origin: OriginSpan,
    pub is_decorated: bool,
}

#[derive(Clone, Debug)]
pub struct PyFuncSummary {
    pub callable: CallableId,
    pub name: Option<String>,
    pub class_idx: Option<usize>,
    pub class_name: Option<String>,
    pub param_count: usize,
    pub param_names: Vec<String>,
    pub is_method: bool,
    pub is_decorated: bool,
    pub is_module: bool,
    pub origin: OriginSpan,
    /// Local imports declared inside this function body.
    pub local_imports: Vec<PyImport>,
    /// Nested functions directly declared inside this function body (`name -> CallableId`).
    pub nested_funcs: BTreeMap<String, CallableId>,
    /// Simple local class-constructor bindings and variable copies inside this CFG.
    pub local_bindings: Vec<LocalBindingFact>,
    /// Call instructions present in this callable's CFG.
    pub calls: Vec<PyCallHint>,
    pub inner_calls: Vec<InnerCall>,
    /// The variables it captures from the functions around it.
    pub captures: Vec<SymbolId>,
}

/// The name a call goes by: `f`, `a.b.f`, or only `f` for `g().f`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalleeName {
    pub text: String,
    pub start: NameStart,
}

impl CalleeName {
    /// The object and the method of `a.b.method`.
    fn method(&self) -> Option<(CalleeName, &str)> {
        let (object, method) = self.text.rsplit_once('.')?;
        let (text, start) = (object.to_string(), self.start);
        Some((CalleeName { text, start }, method))
    }

    /// The name, unless it means nothing outside the function: its first part is a variable that no
    /// import in the function binds as well, or no name at all.
    fn outside(&self, local_imports: &BTreeMap<String, ModuleBinding>) -> Option<&str> {
        let is_visible = match self.start {
            NameStart::Module | NameStart::Default => true,
            // Such as `try: from m import f` with `except ImportError: f = None`.
            NameStart::Local => {
                let first = self.text.split('.').next();
                first.is_some_and(|first| local_imports.contains_key(first))
            }
            NameStart::Value => false,
        };
        is_visible.then_some(self.text.as_str())
    }
}

/// What the name of a callee starts with.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NameStart {
    /// A name of the module, or one that only an import in the function binds.
    Module,
    /// A variable of a function, which hides a name of the module.
    Local,
    /// A parameter. The name has its default value instead, which the caller may replace.
    Default,
    /// A value without a name, whose method the module knows nothing about.
    Value,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalBindingFact {
    /// `var = Callee(...)` (constructor call or function call).
    AssignCall {
        var: SymbolId,
        callee_name: CalleeName,
        /// If `callee_name` resolves to a class, `var` has that class.
        /// True when `callee` is `super()` (used for `super().method()`).
        is_super: bool,
    },
    /// `dst = src` (variable copy).
    CopyVar { dst: SymbolId, src: SymbolId },
    /// `var` is parameter `self` (param 0) of a method.
    IsSelf { var: SymbolId },
    /// `var` is parameter `param_idx` with a simple type annotation.
    ParamHint { var: SymbolId, type_name: String },
}

#[derive(Clone, Debug)]
pub struct PyCallHint {
    pub instr: IlNodeId,
    pub origin: OriginSpan,
    pub callee_name: Option<CalleeName>,
    pub is_dynamic: bool,
    pub receiver_var: Option<SymbolId>,
    pub receiver_is_super: bool,
    pub receiver_is_self_attr: Option<String>,
    pub receiver_dotted: Option<CalleeName>,
    pub method_name: Option<String>,
}

/// Normalizes a path string to forward slashes without leading `./` or trailing `/`.
pub fn normalize_rel_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while s.ends_with('/') {
        s.pop();
    }
    if s == "." { String::new() } else { s }
}

/// Extracts a lightweight [`FileIndexSummary`] from one parsed Python file and its lowered CFGs.
pub fn extract_file_index_summary(
    file_id: FileId,
    rel_path: &str,
    ast: &NormalizedAst,
    cfgs: &FileCfgs,
) -> FileIndexSummary {
    let mut cfg_by_span: FxHashMap<ByteSpan, CallableId> = FxHashMap::default();
    let mut cfg_by_id: FxHashMap<CallableId, &octo_core::FunctionCfg> = FxHashMap::default();
    for cfg in &cfgs.cfgs {
        cfg_by_span.insert(cfg.origin.range, cfg.callable);
        cfg_by_id.insert(cfg.callable, cfg);
    }

    let mut summary = FileIndexSummary {
        file_id,
        rel_path: normalize_rel_path(rel_path),
        language: ast.language,
        imports: Vec::new(),
        all_exports: None,
        has_module_getattr: false,
        module_aliases: BTreeMap::new(),
        classes: Vec::new(),
        top_classes: BTreeMap::new(),
        top_funcs: BTreeMap::new(),
        top_lambdas: BTreeMap::new(),
        funcs: Vec::new(),
        incomplete: cfgs.incomplete.clone(),
    };

    let names = CalleeNames::new(ast, cfgs);
    let mut seen_funcs: FxHashSet<CallableId> = FxHashSet::default();
    let root_children = ast.child_ids(ast.root).to_vec();

    // Module-level CFG (CallableId(0) or matching root span).
    if let Some(mod_cfg) = cfgs.cfgs.iter().find(|c| c.name.is_none()) {
        seen_funcs.insert(mod_cfg.callable);
        let (local_bindings, calls) = extract_cfg_facts(mod_cfg, &names, None, &[]);
        summary.funcs.push(PyFuncSummary {
            callable: mod_cfg.callable,
            name: None,
            class_idx: None,
            class_name: None,
            param_count: 0,
            param_names: Vec::new(),
            is_method: false,
            is_decorated: false,
            is_module: true,
            origin: mod_cfg.origin,
            local_imports: Vec::new(),
            nested_funcs: BTreeMap::new(),
            local_bindings,
            calls,
            inner_calls: inner_calls(mod_cfg, ast),
            captures: Vec::new(),
        });
    }

    let mut extractor = SummaryExtractor {
        file_id,
        ast,
        symbols_ref: &cfgs.symbols,
        names: &names,
        cfg_by_span: &cfg_by_span,
        cfg_by_id: &cfg_by_id,
        seen_funcs: &mut seen_funcs,
        assigned: FxHashSet::default(),
        summary: &mut summary,
    };
    extractor.walk_block(&root_children, true, None, None, false);

    // Ensure any CFG not matched by AST walk still appears in `funcs`.
    for cfg in &cfgs.cfgs {
        if !seen_funcs.contains(&cfg.callable) {
            seen_funcs.insert(cfg.callable);
            let (local_bindings, calls) = extract_cfg_facts(cfg, &names, None, &[]);
            summary.funcs.push(PyFuncSummary {
                callable: cfg.callable,
                name: cfg.name.clone(),
                class_idx: None,
                class_name: None,
                param_count: cfg.params.len(),
                param_names: cfg
                    .params
                    .iter()
                    .map(|&sid| cfgs.symbols.symbol(sid).name.clone())
                    .collect(),
                is_method: false,
                is_decorated: false,
                is_module: false,
                origin: cfg.origin,
                local_imports: Vec::new(),
                nested_funcs: BTreeMap::new(),
                local_bindings,
                calls,
                inner_calls: inner_calls(cfg, ast),
                captures: captured_symbols(cfg),
            });
        }
    }

    summary.funcs.sort_unstable_by_key(|f| f.callable);
    summary
}

fn captured_symbols(cfg: &octo_core::FunctionCfg) -> Vec<SymbolId> {
    cfg.nesting.captures.iter().map(|var| var.symbol).collect()
}

struct SummaryExtractor<'a> {
    file_id: FileId,
    ast: &'a NormalizedAst,
    symbols_ref: &'a octo_core::FileSymbols,
    names: &'a CalleeNames<'a>,
    cfg_by_span: &'a FxHashMap<ByteSpan, CallableId>,
    cfg_by_id: &'a FxHashMap<CallableId, &'a octo_core::FunctionCfg>,
    seen_funcs: &'a mut FxHashSet<CallableId>,
    /// The module variables assigned so far.
    assigned: FxHashSet<&'a str>,
    summary: &'a mut FileIndexSummary,
}

impl<'a> SummaryExtractor<'a> {
    fn walk_block(
        &mut self,
        stmts: &[AstNodeId],
        is_module_level: bool,
        enclosing_class: Option<usize>,
        enclosing_func_idx: Option<usize>,
        is_decorated: bool,
    ) {
        for &id in stmts {
            let node = self.ast.node(id);
            match node.kind {
                AstNodeKind::Import => {
                    let text = self.ast.node_text(id);
                    let parsed = parse_import_statement(text);
                    if is_module_level {
                        self.summary.imports.extend(parsed);
                    } else if let Some(fidx) = enclosing_func_idx {
                        self.summary.funcs[fidx].local_imports.extend(parsed);
                    }
                }
                AstNodeKind::Assign => {
                    if is_module_level {
                        self.handle_module_assign(id);
                    }
                }
                AstNodeKind::Decorated => {
                    // Emit site-deduplicated DecoratorIndirection Precision-tier gap while
                    // continuing to analyze the underlying function/class body conservatively.
                    self.summary.incomplete.push(IncompleteSiteKey::new(
                        self.file_id,
                        node.span,
                        IncompleteCode::DecoratorIndirection,
                        None,
                    ));
                    let kids = self.ast.child_ids(id).to_vec();
                    for child in kids {
                        let ck = self.ast.node(child).kind;
                        if matches!(ck, AstNodeKind::FunctionDef | AstNodeKind::ClassDef) {
                            self.walk_block(
                                &[child],
                                is_module_level,
                                enclosing_class,
                                enclosing_func_idx,
                                true,
                            );
                        }
                    }
                }
                AstNodeKind::ClassDef => {
                    self.handle_class_def(id, is_module_level, is_decorated);
                }
                AstNodeKind::FunctionDef => {
                    self.handle_function_def(
                        id,
                        is_module_level,
                        enclosing_class,
                        enclosing_func_idx,
                        is_decorated,
                    );
                }
                AstNodeKind::If
                | AstNodeKind::Else
                | AstNodeKind::Loop
                | AstNodeKind::Try
                | AstNodeKind::Except
                | AstNodeKind::Finally
                | AstNodeKind::With
                | AstNodeKind::Block => {
                    let kids = self.ast.child_ids(id).to_vec();
                    self.walk_block(
                        &kids,
                        is_module_level,
                        enclosing_class,
                        enclosing_func_idx,
                        false,
                    );
                }
                _ => {}
            }
        }
    }

    fn handle_module_assign(&mut self, assign_id: AstNodeId) {
        let (targets, Some(value)) = assignment_parts(self.ast, assign_id) else {
            return;
        };
        for (stmt, target) in targets {
            self.handle_module_target(stmt, target, value);
        }
    }

    fn handle_module_target(&mut self, assign_id: AstNodeId, target: AstNodeId, rhs: AstNodeId) {
        if self.ast.node(target).kind != AstNodeKind::Identifier {
            return;
        }
        let name = self.ast.node_text(target);
        if name == "__all__" {
            if let Some(exports) = extract_static_string_list(self.ast, rhs) {
                self.summary.all_exports = Some(exports);
            } else {
                // Non-static `__all__` is outside the Python precision tier.
                self.summary.incomplete.push(IncompleteSiteKey::new(
                    self.file_id,
                    self.ast.node(assign_id).span,
                    IncompleteCode::DynamicDispatchOrReflection,
                    None,
                ));
            }
            return;
        }
        if let Some(dotted) = dotted_expr_name(self.ast, rhs) {
            self.summary.module_aliases.insert(name.to_string(), dotted);
        }
        let is_first = self.assigned.insert(name);
        let rhs = self.ast.node(rhs);
        if rhs.kind == AstNodeKind::Lambda
            && let Some(&lambda) = self.cfg_by_span.get(&rhs.span)
        {
            let lambdas = &mut self.summary.top_lambdas;
            lambdas.insert(name.to_string(), (lambda, is_first));
        } else if let Some((_, is_only)) = self.summary.top_lambdas.get_mut(name) {
            *is_only = false;
        }
    }

    fn handle_class_def(&mut self, class_id: AstNodeId, is_module_level: bool, is_decorated: bool) {
        let kids = self.ast.child_ids(class_id).to_vec();
        let mut class_name: Option<String> = None;
        let mut bases: Vec<String> = Vec::new();
        let mut body: Option<AstNodeId> = None;

        for &k in &kids {
            let kn = self.ast.node(k);
            if class_name.is_none() && kn.kind == AstNodeKind::Identifier {
                class_name = Some(self.ast.node_text(k).to_string());
            } else if kn.kind == AstNodeKind::Block {
                body = Some(k);
            } else if class_name.is_some()
                && body.is_none()
                && let Some(base) = dotted_expr_name(self.ast, k)
            {
                bases.push(base);
            }
        }

        let Some(name) = class_name else {
            return;
        };
        let class_idx = self.summary.classes.len();
        self.summary.classes.push(PyClassSummary {
            name: name.clone(),
            bases,
            methods: BTreeMap::new(),
            origin: self.ast.origin_span(class_id),
            is_decorated,
        });
        if is_module_level {
            self.summary.top_classes.insert(name, class_idx);
        }

        if let Some(b) = body {
            let bkids = self.ast.child_ids(b).to_vec();
            self.walk_block(&bkids, false, Some(class_idx), None, false);
        }
    }

    fn handle_function_def(
        &mut self,
        fn_id: AstNodeId,
        is_module_level: bool,
        enclosing_class: Option<usize>,
        enclosing_func_idx: Option<usize>,
        is_decorated: bool,
    ) {
        let fn_span = self.ast.node(fn_id).span;
        let Some(&callable) = self.cfg_by_span.get(&fn_span) else {
            return;
        };
        if !self.seen_funcs.insert(callable) {
            return;
        }
        let cfg = self.cfg_by_id.get(&callable).copied();

        let kids = self.ast.child_ids(fn_id).to_vec();
        let mut fn_name = None;
        let mut params_node = None;
        let mut body_node = None;
        for &k in &kids {
            match self.ast.node(k).kind {
                AstNodeKind::Identifier if fn_name.is_none() => {
                    fn_name = Some(self.ast.node_text(k).to_string());
                }
                AstNodeKind::Parameters => params_node = Some(k),
                AstNodeKind::Block => body_node = Some(k),
                _ => {}
            }
        }

        let param_type_hints = params_node
            .map(|pn| extract_param_type_hints(self.ast, pn))
            .unwrap_or_default();

        // Check for `global` statements inside this function body (without descending into nested defs).
        let mut global_statements = Vec::new();
        if let Some(b) = body_node {
            collect_global_statements(self.ast, b, &mut global_statements);
        }
        for sp in global_statements {
            self.summary.incomplete.push(IncompleteSiteKey::new(
                self.file_id,
                sp,
                IncompleteCode::UnsupportedLanguageConstruct,
                None,
            ));
        }

        let is_method = enclosing_class.is_some();
        let class_name = enclosing_class.map(|ci| self.summary.classes[ci].name.clone());

        if is_module_level && fn_name.as_deref() == Some("__getattr__") {
            self.summary.has_module_getattr = true;
        }

        let (local_bindings, calls) = match cfg {
            Some(c) => extract_cfg_facts(
                c,
                self.names,
                is_method.then_some(c.params.first().copied()).flatten(),
                &param_type_hints,
            ),
            None => (Vec::new(), Vec::new()),
        };

        let func_idx = self.summary.funcs.len();
        self.summary.funcs.push(PyFuncSummary {
            callable,
            name: fn_name.clone(),
            class_idx: enclosing_class,
            class_name,
            param_count: cfg.map_or(0, |c| c.params.len()),
            param_names: cfg
                .map(|c| {
                    c.params
                        .iter()
                        .map(|&sid| self.symbols_ref.symbol(sid).name.clone())
                        .collect()
                })
                .unwrap_or_default(),
            is_method,
            is_decorated,
            is_module: false,
            origin: self.ast.origin_span(fn_id),
            local_imports: Vec::new(),
            nested_funcs: BTreeMap::new(),
            local_bindings,
            calls,
            inner_calls: cfg.map(|c| inner_calls(c, self.ast)).unwrap_or_default(),
            captures: cfg.map(captured_symbols).unwrap_or_default(),
        });

        if let Some(name) = fn_name {
            if let Some(ci) = enclosing_class {
                self.summary.classes[ci].methods.insert(name, callable);
            } else if is_module_level {
                self.summary.top_funcs.insert(name, callable);
            } else if let Some(parent_idx) = enclosing_func_idx {
                self.summary.funcs[parent_idx]
                    .nested_funcs
                    .insert(name, callable);
            }
        }

        if let Some(b) = body_node {
            let bkids = self.ast.child_ids(b).to_vec();
            self.walk_block(&bkids, false, None, Some(func_idx), false);
        }
    }
}

fn collect_global_statements(ast: &NormalizedAst, node_id: AstNodeId, out: &mut Vec<ByteSpan>) {
    let node = ast.node(node_id);
    match node.kind {
        AstNodeKind::FunctionDef | AstNodeKind::ClassDef | AstNodeKind::Lambda => {}
        AstNodeKind::ControlJump
            if matches!(node.detail, AstNodeDetail::Jump(JumpKind::Global)) =>
        {
            out.push(node.span);
        }
        _ => {
            for &kid in ast.child_ids(node_id) {
                collect_global_statements(ast, kid, out);
            }
        }
    }
}

fn extract_param_type_hints(ast: &NormalizedAst, params_node: AstNodeId) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    for &child in ast.child_ids(params_node) {
        let cn = ast.node(child);
        if cn.kind == AstNodeKind::Identifier {
            idx += 1;
            continue;
        }
        if cn.kind == AstNodeKind::Parameter {
            let ckids = ast.child_ids(child);
            if ckids.is_empty() {
                continue;
            }
            for &pk in &ckids[1..] {
                if is_annotation(ast, pk)
                    && let Some(&inner) = ast.child_ids(pk).first()
                    && let Some(tname) = dotted_expr_name(ast, inner)
                {
                    out.push((idx, tname));
                    break;
                }
            }
            idx += 1;
        }
    }
    out
}

fn extract_static_string_list(ast: &NormalizedAst, node_id: AstNodeId) -> Option<Vec<String>> {
    let node = ast.node(node_id);
    if node.kind != AstNodeKind::Container
        || !matches!(
            node.detail,
            AstNodeDetail::Container(
                octo_core::ContainerKind::List | octo_core::ContainerKind::Tuple
            )
        )
    {
        return None;
    }
    let mut items = Vec::new();
    for &child in ast.child_ids(node_id) {
        let cn = ast.node(child);
        if cn.kind != AstNodeKind::Literal {
            return None;
        }
        let raw = ast.node_text(child).trim();
        let unquoted = unquote_python_string(raw)?;
        items.push(unquoted);
    }
    Some(items)
}

fn unquote_python_string(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.len() >= 6
        && ((trimmed.starts_with("\"\"\"") && trimmed.ends_with("\"\"\""))
            || (trimmed.starts_with("'''") && trimmed.ends_with("'''")))
    {
        return Some(trimmed[3..trimmed.len() - 3].to_string());
    }
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return Some(trimmed[1..trimmed.len() - 1].to_string());
    }
    None
}

fn dotted_expr_name(ast: &NormalizedAst, id: AstNodeId) -> Option<String> {
    match ast.node(id).kind {
        AstNodeKind::Identifier => Some(ast.node_text(id).to_string()),
        AstNodeKind::Attribute => {
            let kids = ast.child_ids(id);
            if kids.len() >= 2 {
                let prefix = dotted_expr_name(ast, kids[0])?;
                let attr = ast.node_text(kids[1]);
                Some(format!("{prefix}.{attr}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Finds out what the names of callees in a file start with.
struct CalleeNames<'a> {
    ast: &'a NormalizedAst,
    symbols: &'a FileSymbols,
    /// The names that are default values of parameters (`def f(x, now=time.time)`).
    defaults: FxHashMap<SymbolId, String>,
}

impl<'a> CalleeNames<'a> {
    fn new(ast: &'a NormalizedAst, cfgs: &'a FileCfgs) -> Self {
        let mut names = Self {
            ast,
            symbols: &cfgs.symbols,
            defaults: FxHashMap::default(),
        };
        let functions = cfgs.cfgs.iter().filter_map(|cfg| cfg.origin_ast);
        let params = functions.filter_map(|function| function_params(ast, function));
        for (param, value) in params.flat_map(|params| param_defaults(ast, params)) {
            if let Some(symbol) = names.symbols.symbol_for_node(param)
                && let Some(value_name) = dotted_expr_name(ast, value)
                && names.start(value).0 == NameStart::Module
            {
                names.defaults.insert(symbol, value_name);
            }
        }
        // A function that assigns the parameter calls something else.
        let instrs = cfgs.cfgs.iter().flat_map(|cfg| &cfg.blocks);
        for instr in instrs.flat_map(|block| &block.instrs) {
            if let Some(Lval { base, offsets, .. }) = instr.dst()
                && let VarBase::Local(symbol) = base
                && offsets.is_empty()
                && !instr.is_synthetic
            {
                names.defaults.remove(symbol);
            }
        }
        names
    }

    /// What a dotted name starts with, and its symbol. Not every name of the module has one.
    fn start(&self, name: AstNodeId) -> (NameStart, Option<SymbolId>) {
        let mut first = name;
        while let (AstNodeKind::Attribute, &[object, ..]) =
            (self.ast.node(first).kind, self.ast.child_ids(first))
        {
            first = object;
        }
        if self.ast.node(first).kind != AstNodeKind::Identifier {
            return (NameStart::Value, None);
        }
        let symbol = self.symbols.symbol_for_node(first);
        let hides = |symbol| {
            let info = self.symbols.symbol(symbol);
            let scope = |id: ScopeId| &self.symbols.scopes[id.0 as usize];
            let callable = scope(info.scope).callable;
            // The body of a class sees the name of the module until it assigns its own.
            let around = scope(info.scope).parent.and_then(|id| scope(id).callable);
            let is_in_class = callable.is_some() && callable == around;
            !info.is_global && !is_in_class
        };
        if !symbol.is_some_and(hides) {
            (NameStart::Module, symbol)
        } else {
            (NameStart::Local, symbol)
        }
    }

    fn name(&self, text: &str, callee: Option<AstNodeId>) -> CalleeName {
        let (start, symbol) = callee.map_or((NameStart::Value, None), |callee| self.start(callee));
        let Some(default) = symbol.and_then(|symbol| self.defaults.get(&symbol)) else {
            let text = text.to_string();
            return CalleeName { text, start };
        };
        let rest = text.find('.').map_or("", |dot| &text[dot..]);
        CalleeName {
            text: format!("{default}{rest}"),
            start: NameStart::Default,
        }
    }
}

fn extract_cfg_facts(
    cfg: &octo_core::FunctionCfg,
    names: &CalleeNames<'_>,
    self_param: Option<SymbolId>,
    param_hints: &[(usize, String)],
) -> (Vec<LocalBindingFact>, Vec<PyCallHint>) {
    let mut bindings = Vec::new();
    let mut calls = Vec::new();
    let mut temp_call_callee: FxHashMap<octo_core::TempId, (CalleeName, bool)> =
        FxHashMap::default();
    let mut temp_copy_var: FxHashMap<octo_core::TempId, SymbolId> = FxHashMap::default();
    let mut super_vars: FxHashSet<SymbolId> = FxHashSet::default();

    if let Some(sp) = self_param {
        bindings.push(LocalBindingFact::IsSelf { var: sp });
    }
    for (idx, tname) in param_hints {
        if let Some(&sym) = cfg.params.get(*idx) {
            bindings.push(LocalBindingFact::ParamHint {
                var: sym,
                type_name: tname.clone(),
            });
        }
    }

    for bb in &cfg.blocks {
        for instr in &bb.instrs {
            match &instr.kind {
                IlInstrKind::Call(_) if cfg.nesting.runs.contains_key(&instr.id) => {}
                IlInstrKind::Call(call) => {
                    let dst = &call.dst;
                    let callee = &call.callee;
                    let receiver = &call.receiver;
                    let (
                        callee_name,
                        is_dynamic,
                        receiver_dotted,
                        method_name,
                        recv_var,
                        recv_super,
                        recv_self_attr,
                    ) = match callee {
                        CallTarget::Direct {
                            name, origin_ast, ..
                        } => {
                            let (rv_sym, rv_super, rv_self_attr, rv_dotted, mname) =
                                if let Some(recv) = receiver {
                                    let m = name.rsplit('.').next().map(str::to_string);
                                    let (sym, is_sup, self_attr, dotted) =
                                        inspect_receiver(recv, &temp_call_callee, &super_vars);
                                    (sym, is_sup, self_attr, dotted, m)
                                } else {
                                    (None, false, None, None, None)
                                };
                            (
                                Some(names.name(name, *origin_ast)),
                                false,
                                rv_dotted,
                                mname,
                                rv_sym,
                                rv_super,
                                rv_self_attr,
                            )
                        }
                        CallTarget::Dynamic(_) => (None, true, None, None, None, false, None),
                        CallTarget::Inner { .. } => continue,
                    };

                    if let (Some(d), Some(cname)) = (dst, &callee_name) {
                        let is_sup = cname.text == "super" && receiver.is_none();
                        if d.offsets.is_empty() {
                            match d.base {
                                VarBase::Temp(t) => {
                                    temp_call_callee.insert(t, (cname.clone(), is_sup));
                                }
                                VarBase::Local(sym) | VarBase::Global(sym) => {
                                    if is_sup {
                                        super_vars.insert(sym);
                                    }
                                    bindings.push(LocalBindingFact::AssignCall {
                                        var: sym,
                                        callee_name: cname.clone(),
                                        is_super: is_sup,
                                    });
                                }
                            }
                        }
                    }

                    calls.push(PyCallHint {
                        instr: instr.id,
                        origin: instr.origin,
                        callee_name,
                        is_dynamic,
                        receiver_var: recv_var,
                        receiver_is_super: recv_super,
                        receiver_is_self_attr: recv_self_attr,
                        receiver_dotted,
                        method_name,
                    });
                }
                IlInstrKind::Assign { dst, src } => {
                    if !dst.offsets.is_empty() {
                        continue;
                    }
                    let dst_sym = match dst.base {
                        VarBase::Local(s) | VarBase::Global(s) => Some(s),
                        VarBase::Temp(t) => {
                            if let RvalKind::Var(lv) = &src.kind
                                && lv.offsets.is_empty()
                                && let VarBase::Local(s) | VarBase::Global(s) = lv.base
                            {
                                temp_copy_var.insert(t, s);
                            }
                            None
                        }
                    };
                    if let Some(var) = dst_sym
                        && let RvalKind::Var(lv) = &src.kind
                        && lv.offsets.is_empty()
                    {
                        match lv.base {
                            VarBase::Temp(t) => {
                                if let Some((cname, is_sup)) = temp_call_callee.get(&t) {
                                    if *is_sup {
                                        super_vars.insert(var);
                                    }
                                    bindings.push(LocalBindingFact::AssignCall {
                                        var,
                                        callee_name: cname.clone(),
                                        is_super: *is_sup,
                                    });
                                } else if let Some(&src_sym) = temp_copy_var.get(&t) {
                                    bindings.push(LocalBindingFact::CopyVar {
                                        dst: var,
                                        src: src_sym,
                                    });
                                }
                            }
                            VarBase::Local(src_sym) | VarBase::Global(src_sym) => {
                                if super_vars.contains(&src_sym) {
                                    super_vars.insert(var);
                                }
                                bindings.push(LocalBindingFact::CopyVar {
                                    dst: var,
                                    src: src_sym,
                                });
                            }
                        }
                    }
                }
                IlInstrKind::Opaque { .. } => {}
            }
        }
    }

    (bindings, calls)
}

fn inspect_receiver(
    recv: &Rval,
    temp_call_callee: &FxHashMap<octo_core::TempId, (CalleeName, bool)>,
    super_vars: &FxHashSet<SymbolId>,
) -> (Option<SymbolId>, bool, Option<String>, Option<CalleeName>) {
    match &recv.kind {
        RvalKind::Var(lv) => match (lv.base, lv.offsets.as_slice()) {
            (VarBase::Local(s) | VarBase::Global(s), []) => {
                let is_sup = super_vars.contains(&s);
                (Some(s), is_sup, None, None)
            }
            (VarBase::Local(s) | VarBase::Global(s), [octo_core::LvalOffset::Field(f)]) => {
                (Some(s), false, Some(f.clone()), None)
            }
            (VarBase::Temp(t), []) => {
                if let Some((cname, is_sup)) = temp_call_callee.get(&t) {
                    (None, *is_sup, None, Some(cname.clone()))
                } else {
                    (None, false, None, None)
                }
            }
            _ => (None, false, None, None),
        },
        _ => (None, false, None, None),
    }
}

/// Parses a Python `import` or `from ... import ...` statement slice into [`PyImport`] entries.
fn parse_import_statement(raw: &str) -> Vec<PyImport> {
    let cleaned = strip_python_comments_and_parens(raw);
    let trimmed = cleaned.trim();
    if let Some(rest) = trimmed.strip_prefix("from ") {
        let Some((mod_part, names_part)) = rest.split_once(" import ") else {
            return Vec::new();
        };
        let mod_trim = mod_part.trim();
        let level = mod_trim.bytes().take_while(|&b| b == b'.').count();
        let rem = mod_trim[level..].trim();
        let module = if rem.is_empty() {
            None
        } else {
            Some(rem.to_string())
        };
        if level == 0 && module.as_deref() == Some("__future__") {
            return Vec::new();
        }
        let mut out = Vec::new();
        for item in names_part.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if item == "*" {
                out.push(PyImport::From {
                    level,
                    module: module.clone(),
                    name: "*".to_string(),
                    alias: None,
                });
            } else if let Some((orig, alias)) = split_as_clause(item) {
                out.push(PyImport::From {
                    level,
                    module: module.clone(),
                    name: orig.to_string(),
                    alias: Some(alias.to_string()),
                });
            } else {
                out.push(PyImport::From {
                    level,
                    module: module.clone(),
                    name: item.to_string(),
                    alias: None,
                });
            }
        }
        out
    } else if let Some(rest) = trimmed.strip_prefix("import ") {
        let mut out = Vec::new();
        for item in rest.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if let Some((orig, alias)) = split_as_clause(item) {
                out.push(PyImport::Module {
                    module: orig.to_string(),
                    alias: Some(alias.to_string()),
                });
            } else {
                out.push(PyImport::Module {
                    module: item.to_string(),
                    alias: None,
                });
            }
        }
        out
    } else {
        Vec::new()
    }
}

fn strip_python_comments_and_parens(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for line in s.lines() {
        let code = match line.find('#') {
            Some(pos) => &line[..pos],
            None => line,
        };
        for ch in code.chars() {
            if matches!(ch, '(' | ')' | '\\' | '\r' | '\n' | '\t') {
                out.push(' ');
            } else {
                out.push(ch);
            }
        }
        out.push(' ');
    }
    out
}

fn split_as_clause(item: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = item.split_once(" as ")?;
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    if lhs.is_empty() || rhs.is_empty() {
        None
    } else {
        Some((lhs, rhs))
    }
}

// =============================================================================
// Cross-file Python ProgramIndex & static C3 MRO resolution
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct ClassId(usize);

#[derive(Clone, Debug)]
struct GlobalClassInfo {
    file: FileId,
    raw_bases: Vec<String>,
    resolved_bases: Vec<ClassId>,
    methods: BTreeMap<String, FuncId>,
    origin: OriginSpan,
}

#[derive(Clone, Debug)]
enum ResolvedEntity {
    Func(FuncId),
    /// A variable that holds a lambda, and whether it can hold nothing else.
    Lambda(FuncId, bool),
    Class(ClassId),
    Module(FileId),
    /// Dynamic attribute on a module with PEP 562 `__getattr__`.
    ModuleGetAttr,
    /// Dynamic reflection target (`getattr`, `importlib.import_module`, etc.).
    DynamicReflection,
}

#[derive(Clone, Debug)]
enum ModuleBinding {
    ModuleRef(String), // dotted module name (from `import a.b` or `import a.b as c`)
    FromRef {
        level: usize,
        module: Option<String>,
        attr: String,
    },
}

#[derive(Clone, Debug)]
struct PyFileExportTable {
    module_aliases: BTreeMap<String, String>,
    lambdas: BTreeMap<String, (FuncId, bool)>,
    all_exports: Option<Vec<String>>,
    has_module_getattr: bool,
}

/// Persistent export/class/import index state retained alongside [`ProgramModel`] to support
/// O(calls-in-file) single-file call-graph patching on ADR 0005 Early Cutoff #1 hits.
#[derive(Clone, Debug)]
pub struct PythonIndexState {
    roots: Vec<String>,
    files_by_path: BTreeMap<String, FileId>,
    module_to_file: BTreeMap<String, FileId>,
    file_to_module: FxHashMap<FileId, (String, bool)>,
    file_exports: FxHashMap<FileId, PyFileExportTable>,
    file_top_classes: FxHashMap<FileId, BTreeMap<String, ClassId>>,
    file_top_funcs: FxHashMap<FileId, BTreeMap<String, FuncId>>,
    file_bindings: FxHashMap<FileId, BTreeMap<String, ModuleBinding>>,
    file_wildcards: FxHashMap<FileId, Vec<(usize, Option<String>)>>,
    classes: Vec<GlobalClassInfo>,
    file_class_ids: FxHashMap<FileId, Vec<ClassId>>,
    mro_memo: FxHashMap<ClassId, Option<Vec<ClassId>>>,
    project_method_names: FxHashSet<String>,
    file_func_class: FxHashMap<FuncId, ClassId>,
    file_func_nested: FxHashMap<FuncId, BTreeMap<String, FuncId>>,
    max_poly: usize,
}

impl PythonIndexState {
    fn resolve_file_calls_into(
        &mut self,
        s: &FileIndexSummary,
        model: &mut ProgramModel,
        probe: &mut dyn PathExistenceProbe,
        incomplete: &mut FxHashSet<IncompleteSiteKey>,
        missing_modules: &mut FxHashSet<String>,
    ) {
        let mut resolver = PyResolver {
            roots: &self.roots,
            files_by_path: &self.files_by_path,
            lookup: ModuleLookup::Live {
                module_to_file: &mut self.module_to_file,
                missing_modules,
                probe,
                probed_missing_paths: &mut model.probed_missing_paths,
            },
            file_to_module: &self.file_to_module,
            file_exports: &self.file_exports,
            file_top_classes: &self.file_top_classes,
            file_top_funcs: &self.file_top_funcs,
            file_bindings: &self.file_bindings,
            file_wildcards: &self.file_wildcards,
            incomplete,
        };

        let mut sites = Vec::new();
        resolve_file_calls_with_resolver(
            &self.classes,
            &self.mro_memo,
            &self.project_method_names,
            &self.file_func_class,
            &self.file_func_nested,
            self.max_poly,
            s,
            &model.local_to_func,
            &mut resolver,
            &mut sites,
        );
        for (site_key, meta) in sites {
            model.call_graph.insert_site(site_key, meta);
        }
    }

    fn resolve_file_calls_readonly(
        &self,
        s: &FileIndexSummary,
        local_to_func: &BTreeMap<(FileId, CallableId), FuncId>,
    ) -> ParallelCallResolutionOut {
        let mut local_cache: FxHashMap<String, Option<FileId>> = FxHashMap::default();
        let mut candidate_probes: FxHashSet<String> = FxHashSet::default();
        let mut incomplete: FxHashSet<IncompleteSiteKey> = FxHashSet::default();
        let mut sites: Vec<(CallSiteKey, CallSiteMeta)> = Vec::new();

        {
            let mut resolver = PyResolver {
                roots: &self.roots,
                files_by_path: &self.files_by_path,
                lookup: ModuleLookup::ReadOnly {
                    module_to_file: &self.module_to_file,
                    local_cache: &mut local_cache,
                    candidate_probes: &mut candidate_probes,
                },
                file_to_module: &self.file_to_module,
                file_exports: &self.file_exports,
                file_top_classes: &self.file_top_classes,
                file_top_funcs: &self.file_top_funcs,
                file_bindings: &self.file_bindings,
                file_wildcards: &self.file_wildcards,
                incomplete: &mut incomplete,
            };
            resolve_file_calls_with_resolver(
                &self.classes,
                &self.mro_memo,
                &self.project_method_names,
                &self.file_func_class,
                &self.file_func_nested,
                self.max_poly,
                s,
                local_to_func,
                &mut resolver,
                &mut sites,
            );
        }

        let discovered_modules: Vec<(String, FileId)> = local_cache
            .into_iter()
            .filter_map(|(k, v)| v.map(|fid| (k, fid)))
            .collect();
        ParallelCallResolutionOut {
            sites,
            incomplete,
            discovered_modules,
            candidate_probes,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_file_calls_with_resolver(
    classes: &[GlobalClassInfo],
    mro_memo: &FxHashMap<ClassId, Option<Vec<ClassId>>>,
    project_method_names: &FxHashSet<String>,
    file_func_class: &FxHashMap<FuncId, ClassId>,
    file_func_nested: &FxHashMap<FuncId, BTreeMap<String, FuncId>>,
    max_poly: usize,
    s: &FileIndexSummary,
    local_to_func: &BTreeMap<(FileId, CallableId), FuncId>,
    resolver: &mut PyResolver<'_>,
    out_sites: &mut Vec<(CallSiteKey, CallSiteMeta)>,
) {
    // A function comes before the ones inside it, which see its variables.
    let mut classes_in_file: FxHashMap<SymbolId, BTreeSet<ClassId>> = FxHashMap::default();
    for f in &s.funcs {
        let Some(&caller_fid) = local_to_func.get(&(s.file_id, f.callable)) else {
            continue;
        };
        let current_class = file_func_class.get(&caller_fid).copied();
        let local_imports_map = build_local_import_map(&f.local_imports);
        let nested_map = file_func_nested.get(&caller_fid);

        // Compute flow-insensitive local receiver class sets (bounded fixed-point for copies).
        let captured = f.captures.iter();
        let mut var_classes: FxHashMap<SymbolId, BTreeSet<ClassId>> = captured
            .filter_map(|&var| Some((var, classes_in_file.get(&var)?.clone())))
            .collect();
        // Those whose class is only what a parameter has by default.
        let mut guessed_vars: FxHashSet<SymbolId> = FxHashSet::default();
        for b in &f.local_bindings {
            match b {
                LocalBindingFact::IsSelf { var } => {
                    if let Some(cid) = current_class {
                        var_classes.entry(*var).or_default().insert(cid);
                    }
                }
                LocalBindingFact::ParamHint { var, type_name } => {
                    if let Some(ResolvedEntity::Class(cid)) = resolver.resolve_dotted_in_file(
                        s.file_id,
                        type_name,
                        Some(&local_imports_map),
                        0,
                    ) {
                        var_classes.entry(*var).or_default().insert(cid);
                    }
                }
                LocalBindingFact::AssignCall {
                    var,
                    callee_name,
                    is_super,
                } => {
                    if !*is_super
                        && let Some(ResolvedEntity::Class(cid)) =
                            resolver.resolve_callee(s.file_id, callee_name, &local_imports_map)
                    {
                        var_classes.entry(*var).or_default().insert(cid);
                        if callee_name.start == NameStart::Default {
                            guessed_vars.insert(*var);
                        }
                    }
                }
                LocalBindingFact::CopyVar { .. } => {}
            }
        }
        // Propagate `dst = src` copies until convergence.
        let mut copy_changed = true;
        let mut copy_rounds = 0u32;
        while copy_changed && copy_rounds < 8 {
            copy_changed = false;
            copy_rounds += 1;
            for b in &f.local_bindings {
                if let LocalBindingFact::CopyVar { dst, src } = b
                    && let Some(src_set) = var_classes.get(src).cloned()
                {
                    copy_changed |= guessed_vars.contains(src) && guessed_vars.insert(*dst);
                    let entry = var_classes.entry(*dst).or_default();
                    for cid in src_set {
                        if entry.insert(cid) {
                            copy_changed = true;
                        }
                    }
                }
            }
        }

        // Resolve every call site in this callable.
        let call_ctx = CallResolveCtx {
            file: s.file_id,
            current_class,
            nested_map,
            local_imports: &local_imports_map,
            var_classes: &var_classes,
            classes,
            mro_memo,
            project_method_names,
            max_poly,
        };
        out_sites.extend(inner_call_sites(
            local_to_func,
            (s.file_id, f.callable),
            &f.inner_calls,
        ));
        for call in &f.calls {
            let site_key = CallSiteKey::new(s.file_id, f.callable, call.instr);
            let (mut resolution, receiver_binds_self) =
                resolve_call_site(&call_ctx, call, resolver);
            let mut names = call.callee_name.iter().chain(&call.receiver_dotted);
            if let CallResolution::Resolved(targets) = &mut resolution
                && !targets.is_empty()
                && (names.any(|name| name.start == NameStart::Default)
                    || (call.receiver_var).is_some_and(|var| guessed_vars.contains(&var)))
            {
                resolution = CallResolution::Guessed {
                    targets: std::mem::take(targets),
                    certain: false,
                };
            }
            out_sites.push((
                site_key,
                CallSiteMeta {
                    caller: caller_fid,
                    resolution,
                    receiver_binds_self,
                },
            ));
        }
        classes_in_file.extend(var_classes);
    }
}

impl PythonIndexState {
    /// Patches ONLY `new_summary.file_id`'s callable origins, call-site entries, callee adjacency,
    /// and per-file indexing diagnostics inside `model` after an Early Cutoff #1 hit where
    /// [`FileIndexSummary::callable_structure_eq`] returned `true`.
    pub fn patch_file_in_model(
        &mut self,
        model: &mut ProgramModel,
        new_summary: &FileIndexSummary,
        probe: &mut dyn PathExistenceProbe,
    ) {
        let file_id = new_summary.file_id;

        for f in &new_summary.funcs {
            if let Some(&fid) = model.local_to_func.get(&(file_id, f.callable)) {
                model.funcs[fid.0 as usize].origin = f.origin;
            }
        }
        if let Some(cids) = self.file_class_ids.get(&file_id) {
            for (&cid, cls) in cids.iter().zip(new_summary.classes.iter()) {
                self.classes[cid.0].origin = cls.origin;
            }
        }

        // Remove previous CallGraph sites and adjacency strictly for `file_id`.
        let lo = CallSiteKey::new(file_id, CallableId(0), IlNodeId(0));
        let hi = CallSiteKey::new(file_id, CallableId(u32::MAX), IlNodeId(u32::MAX));
        let old_keys: Vec<CallSiteKey> = model
            .call_graph
            .sites
            .range(lo..=hi)
            .map(|(&k, _)| k)
            .collect();
        for k in old_keys {
            model.call_graph.sites.remove(&k);
        }
        for f in &new_summary.funcs {
            if let Some(&caller_fid) = model.local_to_func.get(&(file_id, f.callable)) {
                model.call_graph.caller_callees.remove(&caller_fid);
            }
        }

        let mut file_incomplete: FxHashSet<IncompleteSiteKey> =
            new_summary.incomplete.iter().copied().collect();
        if let Some(cids) = self.file_class_ids.get(&file_id) {
            for &cid in cids {
                if self.mro_memo.get(&cid) == Some(&None) {
                    file_incomplete.insert(IncompleteSiteKey::new(
                        file_id,
                        self.classes[cid.0].origin.range,
                        IncompleteCode::UnsupportedLanguageConstruct,
                        None,
                    ));
                }
            }
        }

        let mut missing_modules = FxHashSet::default();
        self.resolve_file_calls_into(
            new_summary,
            model,
            probe,
            &mut file_incomplete,
            &mut missing_modules,
        );

        model.incomplete.retain(|inc| inc.file != file_id);
        model.incomplete.extend(file_incomplete);
        model.incomplete.sort_unstable();
        model.incomplete.dedup();
    }
}

/// Builds an immutable [`ProgramModel`] from per-file Python [`FileIndexSummary`] entries.
pub fn build_program_model_from_summaries(
    summaries: &[FileIndexSummary],
    config: &PythonIndexConfig,
    probe: &mut dyn PathExistenceProbe,
) -> ProgramModel {
    let refs: Vec<&FileIndexSummary> = summaries.iter().collect();
    build_program_model_with_state(&refs, config, probe).0
}

/// Builds both [`ProgramModel`] and its reusable [`PythonIndexState`] for incremental patching.
/// Accepts borrowed `&[&FileIndexSummary]` to avoid deep-cloning summaries on watch-mode rebuilds.
pub fn build_program_model_with_state(
    summaries: &[&FileIndexSummary],
    config: &PythonIndexConfig,
    probe: &mut dyn PathExistenceProbe,
) -> (ProgramModel, PythonIndexState) {
    build_program_model_with_state_inner(
        summaries,
        config,
        probe,
        rayon::current_num_threads() > 1,
        None,
    )
}

/// Like [`build_program_model_with_state`], installing Step 6 parallel call resolution into
/// `pool` when `Some` (and running strictly single-threaded when `None` so `--jobs 1` watch
/// engines never touch Rayon's global thread pool).
pub fn build_program_model_with_state_ext(
    summaries: &[&FileIndexSummary],
    config: &PythonIndexConfig,
    probe: &mut dyn PathExistenceProbe,
    pool: Option<&rayon::ThreadPool>,
) -> (ProgramModel, PythonIndexState) {
    build_program_model_with_state_inner(summaries, config, probe, pool.is_some(), pool)
}

fn build_program_model_with_state_inner(
    summaries: &[&FileIndexSummary],
    config: &PythonIndexConfig,
    probe: &mut dyn PathExistenceProbe,
    parallel: bool,
    pool: Option<&rayon::ThreadPool>,
) -> (ProgramModel, PythonIndexState) {
    let mut model = ProgramModel::default();
    let mut incomplete_set: FxHashSet<IncompleteSiteKey> = FxHashSet::default();

    // Index scanned files by normalized rel_path for deterministic lookups.
    let mut files_by_path: BTreeMap<String, FileId> = BTreeMap::new();
    let mut file_exports: FxHashMap<FileId, PyFileExportTable> = FxHashMap::default();
    for s in summaries {
        files_by_path.insert(s.rel_path.clone(), s.file_id);
        file_exports.insert(
            s.file_id,
            PyFileExportTable {
                module_aliases: s.module_aliases.clone(),
                lambdas: BTreeMap::new(),
                all_exports: s.all_exports.clone(),
                has_module_getattr: s.has_module_getattr,
            },
        );
        for &inc in &s.incomplete {
            incomplete_set.insert(inc);
        }
    }

    // 1. Determine Python import roots (explicit `--python-root` or heuristic discovery).
    let roots = resolve_python_roots(
        summaries,
        config,
        &files_by_path,
        probe,
        &mut model.probed_missing_paths,
    );
    model.resolved_roots = roots.clone();

    // 2. Map files <-> dotted module names under the resolved roots.
    // Packages (`pkg/__init__.py`) always shadow sibling modules (`pkg.py`) in Python.
    let mut module_to_file: BTreeMap<String, FileId> = BTreeMap::new();
    let mut module_is_pkg: BTreeMap<String, bool> = BTreeMap::new();
    let mut file_to_module: FxHashMap<FileId, (String, bool)> = FxHashMap::default();
    let insert_mod = |m2f: &mut BTreeMap<String, FileId>,
                      mpkg: &mut BTreeMap<String, bool>,
                      mod_name: &str,
                      is_pkg: bool,
                      fid: FileId| {
        let should_insert = match mpkg.get(mod_name) {
            None => true,
            Some(&prev_is_pkg) => is_pkg && !prev_is_pkg,
        };
        if should_insert {
            m2f.insert(mod_name.to_string(), fid);
            mpkg.insert(mod_name.to_string(), is_pkg);
        }
    };
    // In path order, the order a cold scan numbers files in: a resident engine numbers a new
    // file last, and which of two files a module name means must not depend on that.
    let mut ordered_summaries: Vec<&FileIndexSummary> = summaries.to_vec();
    ordered_summaries.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));

    for s in &ordered_summaries {
        let mut assigned = false;
        for root in &roots {
            if let Some((mod_name, is_pkg)) = path_to_module_name(&s.rel_path, root) {
                insert_mod(
                    &mut module_to_file,
                    &mut module_is_pkg,
                    &mod_name,
                    is_pkg,
                    s.file_id,
                );
                if !assigned {
                    file_to_module.insert(s.file_id, (mod_name, is_pkg));
                    assigned = true;
                }
            }
        }
        if !assigned && let Some((mod_name, is_pkg)) = path_to_module_name(&s.rel_path, "") {
            insert_mod(
                &mut module_to_file,
                &mut module_is_pkg,
                &mod_name,
                is_pkg,
                s.file_id,
            );
            file_to_module.insert(s.file_id, (mod_name, is_pkg));
        }
    }

    // 3. Assign global FuncIds and ClassIds deterministically (sorted by path, CallableId).

    let mut classes: Vec<GlobalClassInfo> = Vec::new();
    let mut file_class_ids: FxHashMap<FileId, Vec<ClassId>> = FxHashMap::default();
    let mut file_class_map: FxHashMap<(FileId, usize), ClassId> = FxHashMap::default();
    let mut file_top_classes: FxHashMap<FileId, BTreeMap<String, ClassId>> = FxHashMap::default();
    let mut file_top_funcs: FxHashMap<FileId, BTreeMap<String, FuncId>> = FxHashMap::default();
    let mut file_func_nested: FxHashMap<FuncId, BTreeMap<String, FuncId>> = FxHashMap::default();
    let mut file_func_class: FxHashMap<FuncId, ClassId> = FxHashMap::default();

    for s in &ordered_summaries {
        let mod_name = file_to_module
            .get(&s.file_id)
            .map(|(m, _)| m.as_str())
            .unwrap_or("");

        let mut cids_for_file = Vec::with_capacity(s.classes.len());
        for (local_ci, cls) in s.classes.iter().enumerate() {
            let gid = ClassId(classes.len());
            cids_for_file.push(gid);
            file_class_map.insert((s.file_id, local_ci), gid);
            classes.push(GlobalClassInfo {
                file: s.file_id,
                raw_bases: cls.bases.clone(),
                resolved_bases: Vec::new(),
                methods: BTreeMap::new(),
                origin: cls.origin,
            });
        }
        if !cids_for_file.is_empty() {
            file_class_ids.insert(s.file_id, cids_for_file);
        }
        let mut top_c = BTreeMap::new();
        for (cname, &local_ci) in &s.top_classes {
            if let Some(&gid) = file_class_map.get(&(s.file_id, local_ci)) {
                top_c.insert(cname.clone(), gid);
            }
        }
        file_top_classes.insert(s.file_id, top_c);

        for f in &s.funcs {
            let fid = FuncId(model.funcs.len() as u32);
            model.local_to_func.insert((s.file_id, f.callable), fid);
            let qualified_name = match (&f.class_name, &f.name) {
                (Some(cn), Some(n)) if !mod_name.is_empty() => Some(format!("{mod_name}.{cn}.{n}")),
                (None, Some(n)) if !mod_name.is_empty() => Some(format!("{mod_name}.{n}")),
                (Some(cn), Some(n)) => Some(format!("{cn}.{n}")),
                (None, Some(n)) => Some(n.clone()),
                _ => (!mod_name.is_empty()).then(|| mod_name.to_string()),
            };
            if let Some(local_ci) = f.class_idx
                && let Some(&gid) = file_class_map.get(&(s.file_id, local_ci))
            {
                file_func_class.insert(fid, gid);
            }
            model.funcs.push(FuncMeta {
                id: fid,
                file: s.file_id,
                callable: f.callable,
                name: f.name.clone(),
                qualified_name,
                param_count: f.param_count,
                param_names: f.param_names.clone(),
                is_method: f.is_method,
                is_pointer_receiver: f.is_method,
                is_decorated: f.is_decorated,
                is_module: f.is_module,
                origin: f.origin,
            });
        }

        let mut top_f = BTreeMap::new();
        for (fname, &cid) in &s.top_funcs {
            if let Some(&fid) = model.local_to_func.get(&(s.file_id, cid)) {
                top_f.insert(fname.clone(), fid);
            }
        }
        file_top_funcs.insert(s.file_id, top_f);
        if let Some(exports) = file_exports.get_mut(&s.file_id) {
            for (name, &(callable, is_only)) in &s.top_lambdas {
                if let Some(&fid) = model.local_to_func.get(&(s.file_id, callable)) {
                    exports.lambdas.insert(name.clone(), (fid, is_only));
                }
            }
        }

        for (local_ci, cls) in s.classes.iter().enumerate() {
            if let Some(&gid) = file_class_map.get(&(s.file_id, local_ci)) {
                for (mname, &cid) in &cls.methods {
                    if let Some(&fid) = model.local_to_func.get(&(s.file_id, cid)) {
                        classes[gid.0].methods.insert(mname.clone(), fid);
                    }
                }
            }
        }

        for f in &s.funcs {
            if let Some(&parent_fid) = model.local_to_func.get(&(s.file_id, f.callable)) {
                let mut nested = BTreeMap::new();
                for (nname, &ncid) in &f.nested_funcs {
                    if let Some(&nfid) = model.local_to_func.get(&(s.file_id, ncid)) {
                        nested.insert(nname.clone(), nfid);
                    }
                }
                if !nested.is_empty() {
                    file_func_nested.insert(parent_fid, nested);
                }
            }
        }
    }

    // 4. Build per-file import tables.
    let mut file_bindings: FxHashMap<FileId, BTreeMap<String, ModuleBinding>> =
        FxHashMap::default();
    let mut file_wildcards: FxHashMap<FileId, Vec<(usize, Option<String>)>> = FxHashMap::default();
    for s in &ordered_summaries {
        let mut bindings = BTreeMap::new();
        let mut wildcards = Vec::new();
        for imp in &s.imports {
            match imp {
                PyImport::Module { module, alias, .. } => {
                    if let Some(a) = alias {
                        bindings.insert(a.clone(), ModuleBinding::ModuleRef(module.clone()));
                    } else if let Some(first) = module.split('.').next() {
                        bindings.insert(
                            first.to_string(),
                            ModuleBinding::ModuleRef(first.to_string()),
                        );
                        if module.contains('.') {
                            bindings
                                .insert(module.clone(), ModuleBinding::ModuleRef(module.clone()));
                        }
                    }
                }
                PyImport::From {
                    level,
                    module,
                    name,
                    alias,
                    ..
                } => {
                    if name == "*" {
                        wildcards.push((*level, module.clone()));
                    } else {
                        let local = alias.as_deref().unwrap_or(name);
                        bindings.insert(
                            local.to_string(),
                            ModuleBinding::FromRef {
                                level: *level,
                                module: module.clone(),
                                attr: name.clone(),
                            },
                        );
                    }
                }
            }
        }
        file_bindings.insert(s.file_id, bindings);
        file_wildcards.insert(s.file_id, wildcards);
    }

    let mut missing_modules: FxHashSet<String> = FxHashSet::default();
    let mut resolver = PyResolver {
        roots: &roots,
        files_by_path: &files_by_path,
        lookup: ModuleLookup::Live {
            module_to_file: &mut module_to_file,
            missing_modules: &mut missing_modules,
            probe,
            probed_missing_paths: &mut model.probed_missing_paths,
        },
        file_to_module: &file_to_module,
        file_exports: &file_exports,
        file_top_classes: &file_top_classes,
        file_top_funcs: &file_top_funcs,
        file_bindings: &file_bindings,
        file_wildcards: &file_wildcards,
        incomplete: &mut incomplete_set,
    };

    // 5. Resolve class base lists and compute static C3 MROs.
    let mut project_method_names: FxHashSet<String> = FxHashSet::default();
    for cls in &classes {
        for m in cls.methods.keys() {
            project_method_names.insert(m.clone());
        }
    }
    for cls in &mut classes {
        let file = cls.file;
        let raw_bases = cls.raw_bases.clone();
        let mut resolved = Vec::new();
        for base in raw_bases {
            if let Some(ResolvedEntity::Class(bc)) =
                resolver.resolve_dotted_in_file(file, &base, None, 0)
            {
                resolved.push(bc);
            }
        }
        cls.resolved_bases = resolved;
    }

    let mut mro_memo: FxHashMap<ClassId, Option<Vec<ClassId>>> = FxHashMap::default();
    for (ci, cls) in classes.iter().enumerate() {
        let cid = ClassId(ci);
        let mut visiting = FxHashSet::default();
        let mro = compute_c3_mro(cid, &classes, &mut mro_memo, &mut visiting);
        if mro.is_none() {
            resolver.incomplete.insert(IncompleteSiteKey::new(
                cls.file,
                cls.origin.range,
                IncompleteCode::UnsupportedLanguageConstruct,
                None,
            ));
        }
    }

    // 6. Taint-independent local receiver class binding pre-pass & CallGraph finalization.
    let max_poly = config.max_polymorphic_targets.max(1) as usize;
    let mut state = PythonIndexState {
        roots,
        files_by_path,
        module_to_file,
        file_to_module,
        file_exports,
        file_top_classes,
        file_top_funcs,
        file_bindings,
        file_wildcards,
        classes,
        file_class_ids,
        mro_memo,
        project_method_names,
        file_func_class,
        file_func_nested,
        max_poly,
    };
    // Parallelize Step 6 call resolution across Rayon workers when enabled;
    // merge strictly in sorted FileId order for byte-for-byte determinism.
    if ordered_summaries.len() > 1 && parallel {
        let local_to_func = &model.local_to_func;
        let run_par = || {
            ordered_summaries
                .par_iter()
                .map(|s| state.resolve_file_calls_readonly(s, local_to_func))
                .collect::<Vec<_>>()
        };
        let per_file: Vec<ParallelCallResolutionOut> = match pool {
            Some(active_pool) => active_pool.install(run_par),
            None => run_par(),
        };
        let mut all_candidate_probes: BTreeSet<String> = BTreeSet::new();
        for mut out in per_file {
            out.discovered_modules
                .sort_unstable_by(|a, b| a.0.cmp(&b.0));
            for (mod_name, fid) in out.discovered_modules {
                state.module_to_file.entry(mod_name).or_insert(fid);
            }
            for (site_key, meta) in out.sites {
                model.call_graph.insert_site(site_key, meta);
            }
            incomplete_set.extend(out.incomplete);
            all_candidate_probes.extend(out.candidate_probes);
        }
        for candidate in all_candidate_probes {
            if !probe.exists(&candidate) {
                model.probed_missing_paths.insert(candidate);
            }
        }
    } else {
        for s in &ordered_summaries {
            state.resolve_file_calls_into(
                s,
                &mut model,
                probe,
                &mut incomplete_set,
                &mut missing_modules,
            );
        }
    }

    model.incomplete = incomplete_set.into_iter().collect();
    model.incomplete.sort_unstable();
    (model, state)
}

fn build_local_import_map(imports: &[PyImport]) -> BTreeMap<String, ModuleBinding> {
    let mut map = BTreeMap::new();
    for imp in imports {
        match imp {
            PyImport::Module { module, alias, .. } => {
                if let Some(a) = alias {
                    map.insert(a.clone(), ModuleBinding::ModuleRef(module.clone()));
                } else if let Some(first) = module.split('.').next() {
                    map.insert(
                        first.to_string(),
                        ModuleBinding::ModuleRef(first.to_string()),
                    );
                    if module.contains('.') {
                        map.insert(module.clone(), ModuleBinding::ModuleRef(module.clone()));
                    }
                }
            }
            PyImport::From {
                level,
                module,
                name,
                alias,
                ..
            } if name != "*" => {
                let local = alias.as_deref().unwrap_or(name);
                map.insert(
                    local.to_string(),
                    ModuleBinding::FromRef {
                        level: *level,
                        module: module.clone(),
                        attr: name.clone(),
                    },
                );
            }
            _ => {}
        }
    }
    map
}

struct CallResolveCtx<'a> {
    file: FileId,
    current_class: Option<ClassId>,
    nested_map: Option<&'a BTreeMap<String, FuncId>>,
    local_imports: &'a BTreeMap<String, ModuleBinding>,
    var_classes: &'a FxHashMap<SymbolId, BTreeSet<ClassId>>,
    classes: &'a [GlobalClassInfo],
    mro_memo: &'a FxHashMap<ClassId, Option<Vec<ClassId>>>,
    project_method_names: &'a FxHashSet<String>,
    max_poly: usize,
}

/// Builtin exception constructors, by their naming convention.
fn is_builtin_exception(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && (name.ends_with("Error") || name.ends_with("Exception") || name.ends_with("Warning"))
}

fn is_python_builtin(name: &str) -> bool {
    matches!(
        name,
        "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "bytes"
            | "bytearray"
            | "complex"
            | "list"
            | "dict"
            | "set"
            | "frozenset"
            | "tuple"
            | "range"
            | "enumerate"
            | "zip"
            | "map"
            | "filter"
            | "sorted"
            | "reversed"
            | "sum"
            | "min"
            | "max"
            | "abs"
            | "round"
            | "divmod"
            | "pow"
            | "isinstance"
            | "issubclass"
            | "type"
            | "id"
            | "hash"
            | "repr"
            | "format"
            | "print"
            | "open"
            | "super"
            | "object"
            | "any"
            | "all"
            | "iter"
            | "next"
            | "hasattr"
            | "callable"
            | "chr"
            | "ord"
            | "hex"
            | "oct"
            | "bin"
            | "slice"
            | "memoryview"
            | "input"
            | "staticmethod"
            | "classmethod"
            | "property"
            | "vars"
            | "dir"
    )
}

fn resolve_call_site(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, bool) {
    let file = ctx.file;
    let current_class = ctx.current_class;
    let nested_map = ctx.nested_map;
    let local_imports = ctx.local_imports;
    let var_classes = ctx.var_classes;
    let classes = ctx.classes;
    let mro_memo = ctx.mro_memo;
    let project_method_names = ctx.project_method_names;
    let max_poly = ctx.max_poly;

    if call.is_dynamic {
        resolver.incomplete.insert(IncompleteSiteKey::new(
            file,
            call.origin.range,
            IncompleteCode::DynamicDispatchOrReflection,
            None,
        ));
        return (
            CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
            false,
        );
    }

    let Some(callee) = &call.callee_name else {
        resolver.incomplete.insert(IncompleteSiteKey::new(
            file,
            call.origin.range,
            IncompleteCode::DynamicDispatchOrReflection,
            None,
        ));
        return (
            CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
            false,
        );
    };

    let name = callee.outside(local_imports);

    // Reflection builtins: `getattr`, `setattr`, `__import__`.
    if matches!(name, Some("getattr" | "setattr" | "__import__")) {
        resolver.incomplete.insert(IncompleteSiteKey::new(
            file,
            call.origin.range,
            IncompleteCode::DynamicDispatchOrReflection,
            None,
        ));
        return (
            CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
            false,
        );
    }

    // 1. Direct call with no receiver (e.g., `helper(x)`, `alias_fn(x)`).
    if call.receiver_var.is_none()
        && !call.receiver_is_super
        && call.receiver_dotted.is_none()
        && call.method_name.is_none()
    {
        if callee.start != NameStart::Default
            && let Some(&nfid) = nested_map.and_then(|nested| nested.get(&callee.text))
        {
            return (CallResolution::Resolved(vec![nfid]), false);
        }
        if let Some(entity) = resolver.resolve_callee(file, callee, local_imports) {
            return entity_to_call_resolution(ctx, entity, call.origin.range, false, resolver);
        }
        let Some(callee_name) = name else {
            let code = IncompleteCode::UnsupportedLanguageConstruct;
            return (CallResolution::Unresolved(code), false);
        };
        // Check if it's an `importlib.*` reflection call.
        if is_importlib_ref(file, callee_name, local_imports, resolver) {
            resolver.incomplete.insert(IncompleteSiteKey::new(
                file,
                call.origin.range,
                IncompleteCode::DynamicDispatchOrReflection,
                None,
            ));
            return (
                CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
                false,
            );
        }
        // ADR 0002: explicitly imported symbol that failed to resolve emits PrecisionTierGap
        // (skip known Python builtins and unimported external helpers).
        let is_imported = local_imports.contains_key(callee_name)
            || resolver
                .file_bindings
                .get(&file)
                .is_some_and(|m| m.contains_key(callee_name));
        // A builtin's behaviour is known: it resolves to no project code, not to a lost call.
        if !is_imported && (is_python_builtin(callee_name) || is_builtin_exception(callee_name)) {
            return (CallResolution::Resolved(Vec::new()), false);
        }
        if is_imported && !is_python_builtin(callee_name) {
            resolver.incomplete.insert(IncompleteSiteKey::new(
                file,
                call.origin.range,
                IncompleteCode::UnsupportedLanguageConstruct,
                None,
            ));
        }
        return (
            CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct),
            false,
        );
    }

    // 2. `super().method(...)` -> next class in C3 MRO after current class.
    let receiver = call.receiver_dotted.as_ref();
    if (call.receiver_is_super || receiver.is_some_and(|name| name.text == "super"))
        && let Some(mname) = call.method_name.as_deref()
        && let Some(cur_cid) = current_class
        && let Some(Some(mro)) = mro_memo.get(&cur_cid)
    {
        for &base_cid in mro.iter().skip(1) {
            if let Some(&mfid) = classes[base_cid.0].methods.get(mname) {
                return (CallResolution::Resolved(vec![mfid]), true);
            }
        }
    }

    // 3. Direct constructor-chained call `MyClass().method(...)` or module/class call `pkg.mod.func(...)` / `MyClass.method(...)`.
    if let Some(entity) = resolver.resolve_callee(file, callee, local_imports) {
        return entity_to_call_resolution(ctx, entity, call.origin.range, false, resolver);
    }

    // Check `importlib.import_module(...)`.
    if name.is_some_and(|name| is_importlib_ref(file, name, local_imports, resolver)) {
        resolver.incomplete.insert(IncompleteSiteKey::new(
            file,
            call.origin.range,
            IncompleteCode::DynamicDispatchOrReflection,
            None,
        ));
        return (
            CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
            false,
        );
    }

    // Check `ClassName.method(...)` (direct class attribute call; does NOT bind `self`).
    if let Some((object, mname)) = callee.method()
        && let Some(ResolvedEntity::Class(cid)) =
            resolver.resolve_callee(file, &object, local_imports)
    {
        if let Some(mfid) = lookup_method_mro(cid, mname, classes, mro_memo) {
            return (CallResolution::Resolved(vec![mfid]), false);
        }
        resolver.incomplete.insert(IncompleteSiteKey::new(
            file,
            call.origin.range,
            IncompleteCode::DynamicDispatchOrReflection,
            None,
        ));
        return (
            CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
            false,
        );
    }

    // Check `MyClass().method(...)` (temporary constructor receiver).
    if let (Some(created), Some(mname)) = (receiver, &call.method_name)
        && let Some(ResolvedEntity::Class(cid)) =
            resolver.resolve_callee(file, created, local_imports)
    {
        if let Some(mfid) = lookup_method_mro(cid, mname, classes, mro_memo) {
            return (CallResolution::Resolved(vec![mfid]), true);
        }
        resolver.incomplete.insert(IncompleteSiteKey::new(
            file,
            call.origin.range,
            IncompleteCode::DynamicDispatchOrReflection,
            None,
        ));
        return (
            CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
            false,
        );
    }

    // 4. Method call on a locally known receiver variable (`obj.method(...)`, `self.method(...)`).
    if let (Some(rv_sym), Some(mname)) = (call.receiver_var, call.method_name.as_deref()) {
        // Ignore `self.attr.method(...)` unless attr class is known — fall through to Unresolved.
        if call.receiver_is_self_attr.is_none()
            && let Some(cids) = var_classes.get(&rv_sym)
            && !cids.is_empty()
        {
            let mut targets: Vec<FuncId> = Vec::new();
            for &cid in cids {
                if let Some(mfid) = lookup_method_mro(cid, mname, classes, mro_memo)
                    && !targets.contains(&mfid)
                {
                    targets.push(mfid);
                }
            }
            targets.sort_unstable();
            if targets.len() == 1 {
                return (CallResolution::Resolved(targets), true);
            }
            if targets.len() > 1 {
                if targets.len() > max_poly {
                    targets.truncate(max_poly);
                    resolver.incomplete.insert(IncompleteSiteKey::new(
                        file,
                        call.origin.range,
                        IncompleteCode::PolymorphicTargetBudgetExceeded,
                        None,
                    ));
                }
                return (CallResolution::PolymorphicMayTaint(targets), true);
            }
        }
    }

    // 5. Unknown-class receiver: NO repo-wide name-only method spraying!
    // Emit Precision-tier gap for direct unknown-class variable receivers (`obj.m()`)
    // and any chained receiver whose method name exists on a project class.
    let is_direct_unknown_receiver = call.receiver_is_self_attr.is_none();
    let matches_project_method = call
        .method_name
        .as_deref()
        .is_some_and(|m| project_method_names.contains(m));
    if is_direct_unknown_receiver || matches_project_method {
        resolver.incomplete.insert(IncompleteSiteKey::new(
            file,
            call.origin.range,
            IncompleteCode::DynamicDispatchOrReflection,
            None,
        ));
    }
    (
        CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
        false,
    )
}

fn entity_to_call_resolution(
    ctx: &CallResolveCtx<'_>,
    entity: ResolvedEntity,
    call_span: ByteSpan,
    receiver_binds_self: bool,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, bool) {
    match entity {
        ResolvedEntity::Func(fid) => (CallResolution::Resolved(vec![fid]), receiver_binds_self),
        ResolvedEntity::Lambda(fid, true) => (CallResolution::Resolved(vec![fid]), false),
        ResolvedEntity::Lambda(fid, false) => {
            let targets = vec![fid];
            let certain = false;
            (CallResolution::Guessed { targets, certain }, false)
        }
        ResolvedEntity::Class(cid) => {
            if let Some(init_fid) = lookup_method_mro(cid, "__init__", ctx.classes, ctx.mro_memo) {
                (CallResolution::Resolved(vec![init_fid]), true)
            } else {
                (CallResolution::Resolved(Vec::new()), false)
            }
        }
        ResolvedEntity::ModuleGetAttr | ResolvedEntity::DynamicReflection => {
            resolver.incomplete.insert(IncompleteSiteKey::new(
                ctx.file,
                call_span,
                IncompleteCode::DynamicDispatchOrReflection,
                None,
            ));
            (
                CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
                false,
            )
        }
        ResolvedEntity::Module(_) => {
            resolver.incomplete.insert(IncompleteSiteKey::new(
                ctx.file,
                call_span,
                IncompleteCode::DynamicDispatchOrReflection,
                None,
            ));
            (
                CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
                false,
            )
        }
    }
}

fn is_importlib_ref(
    file: FileId,
    callee_name: &str,
    local_imports: &BTreeMap<String, ModuleBinding>,
    resolver: &PyResolver<'_>,
) -> bool {
    if callee_name == "importlib" || callee_name.starts_with("importlib.") {
        return true;
    }
    let first = callee_name.split('.').next().unwrap_or(callee_name);
    let binding = local_imports
        .get(first)
        .or_else(|| resolver.file_bindings.get(&file).and_then(|m| m.get(first)));
    match binding {
        Some(ModuleBinding::ModuleRef(m)) => m == "importlib" || m.starts_with("importlib."),
        Some(ModuleBinding::FromRef {
            module: Some(m), ..
        }) => m == "importlib" || m.starts_with("importlib."),
        _ => false,
    }
}

fn lookup_method_mro(
    class_id: ClassId,
    method: &str,
    classes: &[GlobalClassInfo],
    mro_memo: &FxHashMap<ClassId, Option<Vec<ClassId>>>,
) -> Option<FuncId> {
    if let Some(Some(mro)) = mro_memo.get(&class_id) {
        for &cid in mro {
            if let Some(&fid) = classes[cid.0].methods.get(method) {
                return Some(fid);
            }
        }
        None
    } else {
        classes[class_id.0].methods.get(method).copied()
    }
}

/// Standard Python C3 linearization algorithm with cycle guard.
fn compute_c3_mro(
    class_id: ClassId,
    classes: &[GlobalClassInfo],
    memo: &mut FxHashMap<ClassId, Option<Vec<ClassId>>>,
    visiting: &mut FxHashSet<ClassId>,
) -> Option<Vec<ClassId>> {
    if let Some(cached) = memo.get(&class_id) {
        return cached.clone();
    }
    if !visiting.insert(class_id) {
        memo.insert(class_id, None);
        return None;
    }

    let bases = &classes[class_id.0].resolved_bases;
    let mut seqs: Vec<Vec<ClassId>> = Vec::with_capacity(bases.len() + 1);
    for &b in bases {
        let bmro = compute_c3_mro(b, classes, memo, visiting)?;
        seqs.push(bmro);
    }
    if !bases.is_empty() {
        seqs.push(bases.clone());
    }

    let mut result = vec![class_id];
    while seqs.iter().any(|s| !s.is_empty()) {
        seqs.retain(|s| !s.is_empty());
        let mut chosen = None;
        for seq in &seqs {
            let head = seq[0];
            let in_any_tail = seqs.iter().any(|other| other[1..].contains(&head));
            if !in_any_tail {
                chosen = Some(head);
                break;
            }
        }
        let Some(c) = chosen else {
            visiting.remove(&class_id);
            memo.insert(class_id, None);
            return None;
        };
        result.push(c);
        for seq in &mut seqs {
            if seq.first() == Some(&c) {
                seq.remove(0);
            }
        }
    }

    visiting.remove(&class_id);
    memo.insert(class_id, Some(result.clone()));
    Some(result)
}

struct ParallelCallResolutionOut {
    sites: Vec<(CallSiteKey, CallSiteMeta)>,
    incomplete: FxHashSet<IncompleteSiteKey>,
    discovered_modules: Vec<(String, FileId)>,
    candidate_probes: FxHashSet<String>,
}

enum ModuleLookup<'a> {
    Live {
        module_to_file: &'a mut BTreeMap<String, FileId>,
        missing_modules: &'a mut FxHashSet<String>,
        probe: &'a mut dyn PathExistenceProbe,
        probed_missing_paths: &'a mut BTreeSet<String>,
    },
    ReadOnly {
        module_to_file: &'a BTreeMap<String, FileId>,
        local_cache: &'a mut FxHashMap<String, Option<FileId>>,
        candidate_probes: &'a mut FxHashSet<String>,
    },
}

struct PyResolver<'a> {
    roots: &'a [String],
    files_by_path: &'a BTreeMap<String, FileId>,
    lookup: ModuleLookup<'a>,
    file_to_module: &'a FxHashMap<FileId, (String, bool)>,
    file_exports: &'a FxHashMap<FileId, PyFileExportTable>,
    file_top_classes: &'a FxHashMap<FileId, BTreeMap<String, ClassId>>,
    file_top_funcs: &'a FxHashMap<FileId, BTreeMap<String, FuncId>>,
    file_bindings: &'a FxHashMap<FileId, BTreeMap<String, ModuleBinding>>,
    file_wildcards: &'a FxHashMap<FileId, Vec<(usize, Option<String>)>>,
    incomplete: &'a mut FxHashSet<IncompleteSiteKey>,
}

const MAX_RESOLVE_DEPTH: u32 = 16;

impl<'a> PyResolver<'a> {
    fn resolve_module_name(
        &mut self,
        from_file: FileId,
        level: usize,
        module: Option<&str>,
    ) -> Option<String> {
        if level == 0 {
            return module.map(str::to_string);
        }
        let (cur_mod, is_pkg) = self.file_to_module.get(&from_file)?;
        let mut pkg_parts: Vec<&str> = if cur_mod.is_empty() {
            Vec::new()
        } else {
            cur_mod.split('.').collect()
        };
        // Non-package modules drop their module leaf first (level 1 = current package).
        let pops = if *is_pkg {
            level.saturating_sub(1)
        } else {
            level
        };
        for _ in 0..pops {
            pkg_parts.pop();
        }
        if let Some(m) = module
            && !m.is_empty()
        {
            for seg in m.split('.') {
                pkg_parts.push(seg);
            }
        }
        if pkg_parts.is_empty() {
            None
        } else {
            Some(pkg_parts.join("."))
        }
    }

    fn locate_module_file(&mut self, mod_name: &str) -> Option<FileId> {
        if mod_name.is_empty() {
            return None;
        }
        match &mut self.lookup {
            ModuleLookup::Live {
                module_to_file,
                missing_modules,
                probe,
                probed_missing_paths,
            } => {
                if let Some(&fid) = module_to_file.get(mod_name) {
                    return Some(fid);
                }
                if missing_modules.contains(mod_name) {
                    return None;
                }
                let rel = mod_name.replace('.', "/");
                for root in self.roots {
                    let prefix = if root.is_empty() {
                        String::new()
                    } else {
                        format!("{root}/")
                    };
                    // In Python, packages (`pkg/__init__.py`) shadow sibling modules (`pkg.py`).
                    for candidate in [
                        format!("{prefix}{rel}/__init__.py"),
                        format!("{prefix}{rel}.py"),
                    ] {
                        if let Some(&fid) = self.files_by_path.get(&candidate) {
                            module_to_file.insert(mod_name.to_string(), fid);
                            return Some(fid);
                        }
                        if !probe.exists(&candidate) {
                            probed_missing_paths.insert(candidate);
                        }
                    }
                }
                missing_modules.insert(mod_name.to_string());
                None
            }
            ModuleLookup::ReadOnly {
                module_to_file,
                local_cache,
                candidate_probes,
            } => {
                if let Some(&fid) = module_to_file.get(mod_name) {
                    return Some(fid);
                }
                if let Some(&cached) = local_cache.get(mod_name) {
                    return cached;
                }
                let rel = mod_name.replace('.', "/");
                for root in self.roots {
                    let prefix = if root.is_empty() {
                        String::new()
                    } else {
                        format!("{root}/")
                    };
                    for candidate in [
                        format!("{prefix}{rel}/__init__.py"),
                        format!("{prefix}{rel}.py"),
                    ] {
                        if let Some(&fid) = self.files_by_path.get(&candidate) {
                            local_cache.insert(mod_name.to_string(), Some(fid));
                            return Some(fid);
                        }
                        candidate_probes.insert(candidate);
                    }
                }
                local_cache.insert(mod_name.to_string(), None);
                None
            }
        }
    }

    /// What the name of a callee means in the function it is called in.
    fn resolve_callee(
        &mut self,
        file: FileId,
        callee: &CalleeName,
        local_imports: &BTreeMap<String, ModuleBinding>,
    ) -> Option<ResolvedEntity> {
        let name = callee.outside(local_imports)?;
        // The default value of a parameter is worked out outside the function.
        let imports = (callee.start != NameStart::Default).then_some(local_imports);
        self.resolve_dotted_in_file(file, name, imports, 0)
    }

    fn resolve_dotted_in_file(
        &mut self,
        file: FileId,
        dotted: &str,
        local_imports: Option<&BTreeMap<String, ModuleBinding>>,
        depth: u32,
    ) -> Option<ResolvedEntity> {
        if depth > MAX_RESOLVE_DEPTH {
            return None;
        }
        let parts: Vec<&str> = dotted.split('.').collect();
        if parts.is_empty() {
            return None;
        }

        // Try longest matching import alias prefix first (handles `import a.b.c`).
        for prefix_len in (1..=parts.len()).rev() {
            let prefix = parts[..prefix_len].join(".");
            let tail = &parts[prefix_len..];
            let binding = local_imports
                .and_then(|m| m.get(&prefix).cloned())
                .or_else(|| {
                    self.file_bindings
                        .get(&file)
                        .and_then(|m| m.get(&prefix).cloned())
                });
            if let Some(b) = binding {
                let head = match b {
                    ModuleBinding::ModuleRef(target_mod) => {
                        if target_mod == "importlib" || target_mod.starts_with("importlib.") {
                            return Some(ResolvedEntity::DynamicReflection);
                        }
                        self.locate_module_file(&target_mod)
                            .map(ResolvedEntity::Module)
                    }
                    ModuleBinding::FromRef {
                        level,
                        module,
                        attr,
                    } => {
                        if level == 0
                            && (module.as_deref() == Some("importlib")
                                || module
                                    .as_deref()
                                    .is_some_and(|m| m.starts_with("importlib.")))
                        {
                            return Some(ResolvedEntity::DynamicReflection);
                        }
                        let target_mod =
                            self.resolve_module_name(file, level, module.as_deref())?;
                        let target_file = self.locate_module_file(&target_mod)?;
                        if let Some(ent) = self.resolve_attr_in_file(target_file, &attr, depth + 1)
                        {
                            Some(ent)
                        } else {
                            // `from pkg import submod` fallback when attr is not in `__init__.py`.
                            let sub_mod = if target_mod.is_empty() {
                                attr
                            } else {
                                format!("{target_mod}.{attr}")
                            };
                            self.locate_module_file(&sub_mod)
                                .map(ResolvedEntity::Module)
                        }
                    }
                }?;
                return self.follow_tail(head, tail, depth + 1);
            }
        }

        // Not in direct imports — resolve the first segment as local def/alias/wildcard export.
        let head = self.resolve_attr_in_file(file, parts[0], depth + 1)?;
        // Within the file, `nesting` knows better which variable is meant and what it may hold.
        if let ResolvedEntity::Lambda(..) = head
            && depth == 0
            && self.file_exports[&file].lambdas.contains_key(parts[0])
        {
            return None;
        }
        self.follow_tail(head, &parts[1..], depth + 1)
    }

    fn follow_tail(
        &mut self,
        mut cur: ResolvedEntity,
        tail: &[&str],
        depth: u32,
    ) -> Option<ResolvedEntity> {
        if depth > MAX_RESOLVE_DEPTH {
            return None;
        }
        for &seg in tail {
            match cur {
                ResolvedEntity::Module(mod_file) => {
                    if let Some(next) = self.resolve_attr_in_file(mod_file, seg, depth + 1) {
                        cur = next;
                    } else {
                        // Try submodule `mod.seg` if `mod` is a package.
                        let parent_mod = self
                            .file_to_module
                            .get(&mod_file)
                            .map(|(m, _)| m.clone())
                            .unwrap_or_default();
                        let sub_mod = if parent_mod.is_empty() {
                            seg.to_string()
                        } else {
                            format!("{parent_mod}.{seg}")
                        };
                        let sub_file = self.locate_module_file(&sub_mod)?;
                        cur = ResolvedEntity::Module(sub_file);
                    }
                }
                ResolvedEntity::Class(_cid) => {
                    // Class attribute call `MyClass.method(...)` handled below? Wait: resolve method directly on class!
                    return None;
                }
                ResolvedEntity::DynamicReflection => {
                    return Some(ResolvedEntity::DynamicReflection);
                }
                ResolvedEntity::ModuleGetAttr => return Some(ResolvedEntity::ModuleGetAttr),
                ResolvedEntity::Func(_) | ResolvedEntity::Lambda(..) => return None,
            }
        }
        Some(cur)
    }

    fn resolve_attr_in_file(
        &mut self,
        file: FileId,
        name: &str,
        depth: u32,
    ) -> Option<ResolvedEntity> {
        if depth > MAX_RESOLVE_DEPTH {
            return None;
        }
        if let Some(&fid) = self.file_top_funcs.get(&file).and_then(|m| m.get(name)) {
            return Some(ResolvedEntity::Func(fid));
        }
        if let Some(&cid) = self.file_top_classes.get(&file).and_then(|m| m.get(name)) {
            return Some(ResolvedEntity::Class(cid));
        }

        let exports = self.file_exports.get(&file)?;
        if let Some(&(fid, is_only)) = exports.lambdas.get(name) {
            return Some(ResolvedEntity::Lambda(fid, is_only));
        }
        // Module-level alias `x = y`.
        if let Some(alias_target) = exports.module_aliases.get(name).cloned()
            && alias_target != name
        {
            return self.resolve_dotted_in_file(file, &alias_target, None, depth + 1);
        }

        // Imported/re-exported binding in this file (e.g., `__init__.py`).
        if let Some(binding) = self
            .file_bindings
            .get(&file)
            .and_then(|m| m.get(name).cloned())
        {
            match binding {
                ModuleBinding::ModuleRef(target_mod) => {
                    if target_mod == "importlib" || target_mod.starts_with("importlib.") {
                        return Some(ResolvedEntity::DynamicReflection);
                    }
                    return self
                        .locate_module_file(&target_mod)
                        .map(ResolvedEntity::Module);
                }
                ModuleBinding::FromRef {
                    level,
                    module,
                    attr,
                } => {
                    if level == 0
                        && (module.as_deref() == Some("importlib")
                            || module
                                .as_deref()
                                .is_some_and(|m| m.starts_with("importlib.")))
                    {
                        return Some(ResolvedEntity::DynamicReflection);
                    }
                    let target_mod = self.resolve_module_name(file, level, module.as_deref())?;
                    let target_file = self.locate_module_file(&target_mod)?;
                    if let Some(ent) = self.resolve_attr_in_file(target_file, &attr, depth + 1) {
                        return Some(ent);
                    }
                    let sub_mod = if target_mod.is_empty() {
                        attr
                    } else {
                        format!("{target_mod}.{attr}")
                    };
                    return self
                        .locate_module_file(&sub_mod)
                        .map(ResolvedEntity::Module);
                }
            }
        }

        // Wildcard imports `from m import *` honoring static `__all__`!
        let wildcards = self.file_wildcards.get(&file).cloned().unwrap_or_default();
        for (level, module) in wildcards {
            let Some(target_mod) = self.resolve_module_name(file, level, module.as_deref()) else {
                continue;
            };
            let Some(target_file) = self.locate_module_file(&target_mod) else {
                continue;
            };
            let Some(target_exports) = self.file_exports.get(&target_file) else {
                continue;
            };
            let exported = match &target_exports.all_exports {
                Some(all) => all.iter().any(|e| e == name),
                None => !name.starts_with('_'),
            };
            if exported && let Some(ent) = self.resolve_attr_in_file(target_file, name, depth + 1) {
                return Some(ent);
            }
        }

        // PEP 562 module `__getattr__`: unresolved attribute lookups on this module
        // resolve to `ModuleGetAttr` -> `Unresolved(DynamicDispatchOrReflection)`.
        if self
            .file_exports
            .get(&file)
            .is_some_and(|e| e.has_module_getattr)
        {
            return Some(ResolvedEntity::ModuleGetAttr);
        }

        None
    }
}

/// Discovers Python import roots using explicit flags or reported heuristics
/// (`pyproject.toml`, `setup.py`, `src/`, scan root).
fn resolve_python_roots(
    summaries: &[&FileIndexSummary],
    config: &PythonIndexConfig,
    files_by_path: &BTreeMap<String, FileId>,
    probe: &mut dyn PathExistenceProbe,
    probed_missing_paths: &mut BTreeSet<String>,
) -> Vec<String> {
    if !config.explicit_roots.is_empty() {
        let mut out = Vec::new();
        for r in &config.explicit_roots {
            let norm = normalize_rel_path(r);
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
        return out;
    }

    let mut roots: Vec<String> = Vec::new();
    let mut add_root = |r: String| {
        if !roots.contains(&r) {
            roots.push(r);
        }
    };

    // Check candidate parent directories containing `pyproject.toml` or `setup.py`.
    let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();
    candidate_dirs.insert(String::new());
    for s in summaries {
        if let Some((dir, _)) = s.rel_path.rsplit_once('/') {
            let mut cur = dir.to_string();
            loop {
                candidate_dirs.insert(cur.clone());
                match cur.rsplit_once('/') {
                    Some((parent, _)) => cur = parent.to_string(),
                    None => break,
                }
            }
        }
    }

    for dir in &candidate_dirs {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        let pyproject = format!("{prefix}pyproject.toml");
        let setup_py = format!("{prefix}setup.py");
        let has_pyproject = probe.exists(&pyproject);
        if !has_pyproject {
            probed_missing_paths.insert(pyproject);
        }
        let has_setup = probe.exists(&setup_py);
        if !has_setup {
            probed_missing_paths.insert(setup_py);
        }
        if has_pyproject || has_setup {
            let src_dir = format!("{prefix}src");
            let has_src_file = files_by_path
                .keys()
                .any(|p| p.starts_with(&format!("{src_dir}/")));
            if has_src_file || probe.exists(&src_dir) {
                add_root(src_dir);
            }
            add_root(dir.clone());
        }
    }

    // Heuristic: if a top-level `src/` directory contains Python files, prefer it ahead of scan root.
    if files_by_path.keys().any(|p| p.starts_with("src/")) {
        add_root("src".to_string());
    }
    drop(add_root);
    // Non-`__init__.py` ancestor root heuristic: if a subdirectory holds Python files and does NOT
    // contain `__init__.py` itself (and is not already under a confirmed heuristic root), its
    // directory may act as an import root (e.g., `services/app.py` imported as `import app`).
    let mut non_pkg_ancestors: BTreeSet<String> = BTreeSet::new();
    for dir in &candidate_dirs {
        if dir.is_empty() {
            continue;
        }
        let covered_by_explicit_heuristic = roots
            .iter()
            .any(|r| !r.is_empty() && (dir == r || dir.starts_with(&format!("{r}/"))));
        if covered_by_explicit_heuristic {
            continue;
        }
        let init_path = format!("{dir}/__init__.py");
        let parent_has_init = dir
            .rsplit_once('/')
            .is_some_and(|(p, _)| files_by_path.contains_key(&format!("{p}/__init__.py")));
        if !files_by_path.contains_key(&init_path) && !parent_has_init {
            non_pkg_ancestors.insert(dir.clone());
        }
    }
    if !roots.iter().any(String::is_empty) {
        roots.push(String::new());
    }
    for anc in non_pkg_ancestors {
        if !roots.contains(&anc) {
            roots.push(anc);
        }
    }
    roots
}

fn path_to_module_name(rel_path: &str, root: &str) -> Option<(String, bool)> {
    let norm = normalize_rel_path(rel_path);
    let root_norm = normalize_rel_path(root);
    let under_root = if root_norm.is_empty() {
        norm.as_str()
    } else {
        let prefix = format!("{root_norm}/");
        norm.strip_prefix(&prefix)?
    };
    let stem = under_root
        .strip_suffix(".py")
        .or_else(|| under_root.strip_suffix(".pyi"))?;
    if let Some(pkg) = stem.strip_suffix("/__init__") {
        Some((pkg.replace('/', "."), true))
    } else if stem == "__init__" {
        Some((String::new(), true))
    } else {
        Some((stem.replace('/', "."), false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_import_variants() {
        assert_eq!(
            parse_import_statement("import a.b as c, d.e"),
            vec![
                PyImport::Module {
                    module: "a.b".into(),
                    alias: Some("c".into()),
                },
                PyImport::Module {
                    module: "d.e".into(),
                    alias: None,
                },
            ]
        );
        assert_eq!(
            parse_import_statement(
                "from ..pkg.mod import (\n    run as r, # comment\n    other\n)"
            ),
            vec![
                PyImport::From {
                    level: 2,
                    module: Some("pkg.mod".into()),
                    name: "run".into(),
                    alias: Some("r".into()),
                },
                PyImport::From {
                    level: 2,
                    module: Some("pkg.mod".into()),
                    name: "other".into(),
                    alias: None,
                },
            ]
        );
        assert_eq!(
            parse_import_statement("from lib import *"),
            vec![PyImport::From {
                level: 0,
                module: Some("lib".into()),
                name: "*".into(),
                alias: None,
            }]
        );
    }

    #[test]
    fn c3_mro_linearizes_diamond_inheritance() {
        // D(B, C), B(A), C(A), A() -> [D, B, C, A]
        let origin = OriginSpan::direct(FileId(0), ByteSpan::new(0, 1));
        let classes = vec![
            GlobalClassInfo {
                file: FileId(0),
                raw_bases: vec![],
                resolved_bases: vec![],
                methods: BTreeMap::new(),
                origin,
            },
            GlobalClassInfo {
                file: FileId(0),
                raw_bases: vec!["A".into()],
                resolved_bases: vec![ClassId(0)],
                methods: BTreeMap::new(),
                origin,
            },
            GlobalClassInfo {
                file: FileId(0),
                raw_bases: vec!["A".into()],
                resolved_bases: vec![ClassId(0)],
                methods: BTreeMap::new(),
                origin,
            },
            GlobalClassInfo {
                file: FileId(0),
                raw_bases: vec!["B".into(), "C".into()],
                resolved_bases: vec![ClassId(1), ClassId(2)],
                methods: BTreeMap::new(),
                origin,
            },
        ];
        let mut memo = FxHashMap::default();
        let mut visiting = FxHashSet::default();
        let mro = compute_c3_mro(ClassId(3), &classes, &mut memo, &mut visiting).unwrap();
        assert_eq!(mro, vec![ClassId(3), ClassId(1), ClassId(2), ClassId(0)]);
    }
}
