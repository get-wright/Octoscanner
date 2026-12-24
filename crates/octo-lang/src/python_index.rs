//! Standalone Python `ProgramIndex` / `LanguageIndexAdapter` per ADR 0002 and ADR 0004.
//!
//! Resolves explicit `--python-root` paths or heuristic roots (`pyproject.toml`, `setup.py`,
//! `src/`, scan root), absolute/relative imports, aliases, `__init__.py` re-exports,
//! `from m import *` honoring static `__all__`, direct calls, and methods on locally known
//! receiver classes via static C3 MRO — without ever invoking a Python interpreter.

use crate::nesting::{InnerCall, enclosing_functions, inner_call_sites, inner_calls};
use crate::python_cfg::{assignment_parts, function_params, is_annotation, param_defaults};
use crate::python_modules::{PythonModule, PythonModules, PythonRoot, RootKind};
use crate::python_names::string_list;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, BasicBlockId, ByteSpan, CallInstr, CallResolution,
    CallSiteKey, CallSiteMeta, CallTarget, CallableId, FileCfgs, FileId, FileSymbols, FuncId,
    FuncMeta, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey,
    JumpKind, LanguageId, NormalizedAst, OriginSpan, PathExistenceProbe, ProgramModel, Rval,
    RvalKind, ScopeId, SymbolId, VarBase,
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

impl PyImport {
    fn is_star(&self) -> bool {
        matches!(self, Self::From { name, .. } if name == "*")
    }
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
    /// The imports inside this function body, after those of the functions around it.
    pub local_imports: Vec<PyImport>,
    /// How many of them are from the functions around it.
    pub outer_imports: usize,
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
    /// The same with the default value of the parameter that the name starts with, if the parameter
    /// may still have it. The caller may have passed another.
    pub default: Option<String>,
}

impl CalleeName {
    /// What may be called: what the name is bound to, and the default value.
    fn meanings(&self) -> impl Iterator<Item = CalleeMeaning<'_>> {
        let written = CalleeMeaning {
            text: &self.text,
            start: self.start,
        };
        let default = self.default.as_deref().map(|text| CalleeMeaning {
            text,
            start: NameStart::Default,
        });
        std::iter::once(written).chain(default)
    }
}

/// One thing that a [`CalleeName`] may stand for.
#[derive(Copy, Clone)]
struct CalleeMeaning<'a> {
    text: &'a str,
    start: NameStart,
}

impl<'a> CalleeMeaning<'a> {
    /// The object and the method of `a.b.method`.
    fn method(self) -> Option<(Self, &'a str)> {
        let (text, method) = self.text.rsplit_once('.')?;
        Some((Self { text, ..self }, method))
    }

    /// The name, unless it means nothing outside the function.
    fn outside(self) -> Option<&'a str> {
        matches!(self.start, NameStart::Outer | NameStart::Default).then_some(self.text)
    }
}

/// What the name of a callee starts with.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NameStart {
    /// A name of the module, or one that an import may have bound.
    Outer,
    /// A variable of a function, which hides a name of the module.
    Local,
    /// The default value of a parameter, which the name has instead.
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
    let mut cfg_by_id: FxHashMap<CallableId, &FunctionCfg> = FxHashMap::default();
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
            outer_imports: 0,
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
                outer_imports: 0,
                nested_funcs: BTreeMap::new(),
                local_bindings,
                calls,
                inner_calls: inner_calls(cfg, ast),
                captures: captured_symbols(cfg),
            });
        }
    }

    summary.funcs.sort_unstable_by_key(|f| f.callable);
    link_local_imports(&mut summary.funcs, &cfgs.symbols);
    summary
}

/// Lets inner functions see what the functions around them import.
fn link_local_imports(funcs: &mut [PyFuncSummary], symbols: &FileSymbols) {
    let importing = (funcs.iter()).filter(|f| !f.is_module && !f.local_imports.is_empty());
    let imports: BTreeMap<CallableId, Vec<PyImport>> = importing
        .map(|f| (f.callable, f.local_imports.clone()))
        .collect();
    if imports.is_empty() {
        return;
    }
    let around = enclosing_functions(symbols);
    for func in funcs {
        let around = around.get(&func.callable).into_iter().flatten();
        let outer = around.filter_map(|outer| imports.get(outer)).flatten();
        let own = std::mem::take(&mut func.local_imports);
        func.local_imports = outer.cloned().collect();
        func.outer_imports = func.local_imports.len();
        func.local_imports.extend(own);
    }
}

fn captured_symbols(cfg: &FunctionCfg) -> Vec<SymbolId> {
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
                    let parsed = import_statement(self.ast, id);
                    let is_star = parsed.iter().any(PyImport::is_star);
                    let may_not_run = node.parent != Some(self.ast.root);
                    if is_module_level && is_star && may_not_run {
                        // The last `*` that surely runs counts, or else the first of the others.
                        self.summary.imports.splice(..0, parsed);
                    } else if is_module_level {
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
            if let Some(exports) = string_list(self.ast, rhs) {
                self.summary.all_exports = Some(exports.into_iter().map(String::from).collect());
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
            outer_imports: 0,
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
    /// The parameters that surely have another value than their default when a block starts.
    replaced: FxHashMap<(CallableId, BasicBlockId), FxHashSet<SymbolId>>,
}

impl<'a> CalleeNames<'a> {
    fn new(ast: &'a NormalizedAst, cfgs: &'a FileCfgs) -> Self {
        let mut names = Self {
            ast,
            symbols: &cfgs.symbols,
            defaults: FxHashMap::default(),
            replaced: FxHashMap::default(),
        };
        let mut functions: Vec<&FunctionCfg> = cfgs.cfgs.iter().collect();
        // A function comes before the ones inside it.
        functions.sort_by_key(|cfg| cfg.callable);
        // The parameters that are replaced when an inner function is created.
        let mut created: FxHashMap<AstNodeId, FxHashSet<SymbolId>> = FxHashMap::default();
        for cfg in functions {
            let before = cfg
                .origin_ast
                .and_then(|function| created.remove(&function));
            let before = before.unwrap_or_default();
            names.add_defaults(cfg, &before);
            names.add_replaced(cfg, &before);
            for block in &cfg.blocks {
                let mut replaced = names.replaced_at(cfg, block.id);
                for instr in &block.instrs {
                    if let IlInstrKind::Call(call) = &instr.kind
                        && let CallTarget::Inner { func, .. } = call.callee
                    {
                        let known = created.entry(func).or_insert_with(|| replaced.clone());
                        known.retain(|param| replaced.contains(param));
                    }
                    names.replace(&mut replaced, instr);
                }
            }
        }
        names
    }

    /// `replaced` are the parameters that have another value when the function is defined.
    fn add_defaults(&mut self, cfg: &FunctionCfg, replaced: &FxHashSet<SymbolId>) {
        let params = (cfg.origin_ast).and_then(|function| function_params(self.ast, function));
        for (param, value) in params
            .into_iter()
            .flat_map(|list| param_defaults(self.ast, list))
        {
            let (Some(symbol), Some(text)) = (
                self.symbols.symbol_for_node(param),
                dotted_expr_name(self.ast, value),
            ) else {
                continue;
            };
            // In `def g(call=call)`, that of the parameter of the function around it.
            let value = self.name(&text, Some(value), replaced);
            let is_outer = value.start == NameStart::Outer;
            if let Some(default) = is_outer.then_some(value.text).or(value.default) {
                self.defaults.insert(symbol, default);
            }
        }
    }

    fn may_be_default(&self, call: &CallInstr, replaced: &FxHashSet<SymbolId>) -> bool {
        let CallTarget::Direct {
            name, origin_ast, ..
        } = &call.callee
        else {
            return false;
        };
        let name = self.name(name, *origin_ast, replaced);
        name.default.is_some()
    }

    /// Finds what `cfg` replaces on every way to a block, or was replaced `before`.
    fn add_replaced(&mut self, cfg: &FunctionCfg, before: &FxHashSet<SymbolId>) {
        let mut writes: BTreeMap<SymbolId, FxHashSet<BasicBlockId>> = BTreeMap::new();
        for block in &cfg.blocks {
            for variable in block.instrs.iter().filter_map(replaced_variable) {
                if self.defaults.contains_key(&variable) {
                    writes.entry(variable).or_default().insert(block.id);
                }
            }
        }
        if !before.is_empty() {
            let blocks = cfg.blocks.iter().map(|block| (cfg.callable, block.id));
            (self.replaced).extend(blocks.map(|block| (block, before.clone())));
        }
        if writes.is_empty() {
            return;
        }
        let mut next: FxHashMap<BasicBlockId, Vec<BasicBlockId>> = FxHashMap::default();
        for &(from, to, _) in &cfg.edges {
            next.entry(from).or_default().push(to);
        }
        for (param, writes) in writes {
            // The blocks at whose start it may still have its default.
            let mut reached = FxHashSet::from_iter([cfg.entry]);
            let mut pending = vec![cfg.entry];
            while let Some(block) = pending.pop() {
                if !writes.contains(&block) {
                    let after = next.get(&block).into_iter().flatten();
                    pending.extend(after.filter(|&&to| reached.insert(to)));
                }
            }
            for block in cfg
                .blocks
                .iter()
                .filter(|block| !reached.contains(&block.id))
            {
                let replaced = self.replaced.entry((cfg.callable, block.id));
                replaced.or_default().insert(param);
            }
        }
    }

    fn replaced_at(&self, cfg: &FunctionCfg, block: BasicBlockId) -> FxHashSet<SymbolId> {
        let replaced = self.replaced.get(&(cfg.callable, block));
        replaced.cloned().unwrap_or_default()
    }

    /// Adds what `instr` replaces.
    fn replace(&self, replaced: &mut FxHashSet<SymbolId>, instr: &IlInstr) {
        let variable = replaced_variable(instr);
        replaced.extend(variable.filter(|variable| self.defaults.contains_key(variable)));
    }

    /// What a dotted name starts with, and its symbol. Not every name of the module has one.
    /// Whether a variable may be an import is decided by the table that rules use too.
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
        if !symbol.is_some_and(hides) || self.ast.names.has(first) {
            (NameStart::Outer, symbol)
        } else {
            (NameStart::Local, symbol)
        }
    }

    /// `replaced` are the parameters that surely have another value than their default here.
    fn name(
        &self,
        text: &str,
        callee: Option<AstNodeId>,
        replaced: &FxHashSet<SymbolId>,
    ) -> CalleeName {
        let (start, symbol) = callee.map_or((NameStart::Value, None), |callee| self.start(callee));
        let param = symbol.filter(|symbol| !replaced.contains(symbol));
        let default = param.and_then(|param| self.defaults.get(&param));
        let rest = text.find('.').map_or("", |dot| &text[dot..]);
        CalleeName {
            text: text.to_string(),
            start,
            default: default.map(|default| format!("{default}{rest}")),
        }
    }
}

/// The variable that `instr` gives another value. What gives a parameter its default stands for no
/// name in the code.
fn replaced_variable(instr: &IlInstr) -> Option<SymbolId> {
    let dst = instr.dst()?;
    let is_written = !instr.is_synthetic || dst.origin_ast.is_some();
    match dst.base {
        VarBase::Local(symbol) if dst.offsets.is_empty() && is_written => Some(symbol),
        _ => None,
    }
}

fn extract_cfg_facts(
    cfg: &FunctionCfg,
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
        let mut replaced = names.replaced_at(cfg, bb.id);
        for instr in &bb.instrs {
            match &instr.kind {
                // An inner function, unless a parameter may still have its default value.
                IlInstrKind::Call(call)
                    if cfg.nesting.runs.contains_key(&instr.id)
                        && !names.may_be_default(call, &replaced) => {}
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
                                Some(names.name(name, *origin_ast, &replaced)),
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
            names.replace(&mut replaced, instr);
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

/// The module of a `from` statement, and what an `import` or `from` statement imports. Nothing for
/// the parts of one, which are also [`AstNodeKind::Import`] nodes, and for `from __future__`.
fn import_parts(ast: &NormalizedAst, id: AstNodeId) -> Option<(Option<AstNodeId>, &[AstNodeId])> {
    let node = ast.node(id);
    let is_part = |parent: AstNodeId| ast.node(parent).kind == AstNodeKind::Import;
    if node.kind != AstNodeKind::Import || node.parent.is_some_and(is_part) {
        return None;
    }
    let text = ast.node_text(id);
    let starts_with = |keyword| {
        let rest = text.strip_prefix(keyword);
        rest.is_some_and(|rest: &str| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
    };
    let children = ast.child_ids(id);
    if starts_with("import") {
        return Some((None, children));
    }
    let (&module, entries) = children.split_first().filter(|_| starts_with("from"))?;
    (dotted_path(ast, module) != "__future__").then_some((Some(module), entries))
}

/// What a Python `import` or `from ... import ...` statement imports.
pub(crate) fn import_statement(ast: &NormalizedAst, id: AstNodeId) -> Vec<PyImport> {
    let Some((module, entries)) = import_parts(ast, id) else {
        return Vec::new();
    };
    let Some(module) = module else {
        let entries = entries.iter().map(|&entry| import_entry(ast, entry));
        return entries
            .map(|(module, alias)| PyImport::Module { module, alias })
            .collect();
    };
    let module = dotted_path(ast, module);
    let name = module.trim_start_matches('.');
    let entries = entries.iter().map(|&entry| match ast.node_text(entry) {
        "*" => ("*".to_string(), None),
        _ => import_entry(ast, entry),
    });
    entries
        .map(|(entry, alias)| PyImport::From {
            level: module.len() - name.len(),
            module: (!name.is_empty()).then(|| name.to_string()),
            name: entry,
            alias,
        })
        .collect()
}

/// The identifiers that an import statement binds, which are not known for `*`. With each goes the
/// part of the code that says what it is: `a` for `import a.b`, which binds the module `a`.
pub(crate) fn imported_names(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> impl Iterator<Item = (AstNodeId, &str)> {
    let (module, entries) = import_parts(ast, id).unwrap_or_default();
    entries.iter().filter_map(move |&entry| {
        let alias = match *ast.child_ids(entry) {
            [name, alias] if ast.node(name).kind == AstNodeKind::Import => Some(alias),
            _ => None,
        };
        let mut name = alias.unwrap_or(entry);
        while ast.node(name).kind != AstNodeKind::Identifier {
            name = *ast.child_ids(name).first()?;
        }
        let is_module = module.is_none() && alias.is_none();
        Some((name, ast.node_text(if is_module { name } else { id })))
    })
}

/// `name as alias`, or a name alone.
fn import_entry(ast: &NormalizedAst, id: AstNodeId) -> (String, Option<String>) {
    match *ast.child_ids(id) {
        [name, alias] if ast.node(name).kind == AstNodeKind::Import => {
            (dotted_path(ast, name), Some(ast.node_text(alias).into()))
        }
        _ => (dotted_path(ast, id), None),
    }
}

/// `a.b.c`, or `..a.b` for a relative import.
fn dotted_path(ast: &NormalizedAst, id: AstNodeId) -> String {
    let mut path = String::new();
    let mut pending = vec![id];
    while let Some(id) = pending.pop() {
        match (ast.node(id).kind, ast.child_ids(id)) {
            (AstNodeKind::Identifier, _) => {
                if !path.is_empty() && !path.ends_with('.') {
                    path.push('.');
                }
                path.push_str(ast.node_text(id));
            }
            (_, []) => path.extend(ast.node_text(id).chars().filter(|&c| c == '.')),
            (_, parts) => pending.extend(parts.iter().rev()),
        }
    }
    path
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
    modules: PythonModules,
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
        &self,
        s: &FileIndexSummary,
        model: &mut ProgramModel,
        incomplete: &mut FxHashSet<IncompleteSiteKey>,
        missing_modules: &mut FxHashSet<String>,
    ) {
        let mut resolver = PyResolver {
            modules: &self.modules,
            missing: missing_modules,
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
        let mut missing_modules: FxHashSet<String> = FxHashSet::default();
        let mut incomplete: FxHashSet<IncompleteSiteKey> = FxHashSet::default();
        let mut sites: Vec<(CallSiteKey, CallSiteMeta)> = Vec::new();

        {
            let mut resolver = PyResolver {
                modules: &self.modules,
                missing: &mut missing_modules,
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

        ParallelCallResolutionOut {
            sites,
            incomplete,
            missing_modules,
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
    // Those whose class is only what a parameter has by default.
    let mut guessed_vars: FxHashSet<SymbolId> = FxHashSet::default();
    for f in &s.funcs {
        let Some(&caller_fid) = local_to_func.get(&(s.file_id, f.callable)) else {
            continue;
        };
        let current_class = file_func_class.get(&caller_fid).copied();
        let local_imports_map = build_local_import_map(&f.local_imports);
        let outer_imports = &f.local_imports[..f.outer_imports];
        let imports = VisibleImports {
            inside: &local_imports_map,
            // Most functions have no imports of their own.
            outside: &build_local_import_map(outer_imports),
        };
        let nested_map = file_func_nested.get(&caller_fid);

        // Compute flow-insensitive local receiver class sets (bounded fixed-point for copies).
        let captured = f.captures.iter();
        let mut var_classes: FxHashMap<SymbolId, BTreeSet<ClassId>> = captured
            .filter_map(|&var| Some((var, classes_in_file.get(&var)?.clone())))
            .collect();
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
                    for meaning in callee_name.meanings().filter(|_| !*is_super) {
                        if let Some(ResolvedEntity::Class(cid)) =
                            resolver.resolve_callee(s.file_id, meaning, imports)
                        {
                            var_classes.entry(*var).or_default().insert(cid);
                            if callee_name.default.is_some() {
                                guessed_vars.insert(*var);
                            }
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
            imports,
            var_classes: &var_classes,
            classes,
            mro_memo,
            project_method_names,
            max_poly,
        };
        let mut inner: BTreeMap<CallSiteKey, CallSiteMeta> =
            inner_call_sites(local_to_func, (s.file_id, f.callable), &f.inner_calls).collect();
        for call in &f.calls {
            let site_key = CallSiteKey::new(s.file_id, f.callable, call.instr);
            let is_guess = (call.receiver_var).is_some_and(|var| guessed_vars.contains(&var));
            let (mut resolution, mut receiver_binds_self) =
                resolve_call(&call_ctx, call, is_guess, resolver);
            // The name may also be bound to an inner function.
            if let Some(known) = inner.remove(&site_key) {
                let mut targets = known.resolution.targets().to_vec();
                if !receiver_binds_self {
                    targets.extend(resolution.targets());
                }
                receiver_binds_self = false;
                let certain = false;
                resolution = CallResolution::Guessed { targets, certain };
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
        out_sites.extend(inner);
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
            &mut file_incomplete,
            &mut missing_modules,
        );
        let probed = &mut model.probed_missing_paths;
        probe_missing_modules(&missing_modules, &self.roots, probe, probed);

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
    let python_roots = resolve_python_roots(
        summaries.iter().map(|s| s.rel_path.as_str()),
        config,
        &files_by_path,
        probe,
        &mut model.probed_missing_paths,
    );
    let roots: Vec<String> = python_roots
        .iter()
        .filter(|root| root.kind != RootKind::Own)
        .map(|root| root.dir.clone())
        .collect();
    model.resolved_roots.clone_from(&roots);

    // 2. Map files <-> dotted module names under the resolved roots.
    // In path order, the order a cold scan numbers files in: a resident engine numbers a new
    // file last, and which of two files a module name means must not depend on that.
    let mut ordered_summaries: Vec<&FileIndexSummary> = summaries.to_vec();
    ordered_summaries.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let modules = PythonModules::new(
        ordered_summaries
            .iter()
            .map(|s| (s.rel_path.as_str(), s.file_id)),
        python_roots,
    );

    // 3. Assign global FuncIds and ClassIds deterministically (sorted by path, CallableId).

    let mut classes: Vec<GlobalClassInfo> = Vec::new();
    let mut file_class_ids: FxHashMap<FileId, Vec<ClassId>> = FxHashMap::default();
    let mut file_class_map: FxHashMap<(FileId, usize), ClassId> = FxHashMap::default();
    let mut file_top_classes: FxHashMap<FileId, BTreeMap<String, ClassId>> = FxHashMap::default();
    let mut file_top_funcs: FxHashMap<FileId, BTreeMap<String, FuncId>> = FxHashMap::default();
    let mut file_func_nested: FxHashMap<FuncId, BTreeMap<String, FuncId>> = FxHashMap::default();
    let mut file_func_class: FxHashMap<FuncId, ClassId> = FxHashMap::default();

    for s in &ordered_summaries {
        let mod_name = modules
            .place(s.file_id)
            .map_or("", |place| place.name.as_str());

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
        modules: &modules,
        missing: &mut missing_modules,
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
    let state = PythonIndexState {
        roots,
        modules,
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
        for out in per_file {
            for (site_key, meta) in out.sites {
                model.call_graph.insert_site(site_key, meta);
            }
            incomplete_set.extend(out.incomplete);
            missing_modules.extend(out.missing_modules);
        }
    } else {
        for s in &ordered_summaries {
            state.resolve_file_calls_into(s, &mut model, &mut incomplete_set, &mut missing_modules);
        }
    }

    let probed = &mut model.probed_missing_paths;
    probe_missing_modules(&missing_modules, &state.roots, probe, probed);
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

/// The imports that a function sees, by the name they bind.
#[derive(Copy, Clone)]
struct VisibleImports<'a> {
    inside: &'a BTreeMap<String, ModuleBinding>,
    /// Without those of the function itself. The default value of a parameter is worked out there.
    outside: &'a BTreeMap<String, ModuleBinding>,
}

impl<'a> VisibleImports<'a> {
    fn of(self, callee: CalleeMeaning<'_>) -> &'a BTreeMap<String, ModuleBinding> {
        match callee.start {
            NameStart::Default => self.outside,
            _ => self.inside,
        }
    }
}

struct CallResolveCtx<'a> {
    file: FileId,
    current_class: Option<ClassId>,
    nested_map: Option<&'a BTreeMap<String, FuncId>>,
    imports: VisibleImports<'a>,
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

/// Finds what a call may run. If that rests on the default value of a parameter, or on the class
/// of an object that does (`is_guess`), it may run something else as well.
fn resolve_call(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    is_guess: bool,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, bool) {
    let names = [&call.callee_name, &call.receiver_dotted];
    let has_default = |name: &CalleeName| name.default.is_some();
    let is_known_object =
        (call.receiver_var).is_some_and(|variable| ctx.var_classes.contains_key(&variable));
    let [callees, created] = names.map(|name| match name {
        // Without its default, nothing is known of a parameter.
        Some(name) if has_default(name) && name.start == NameStart::Local && !is_known_object => {
            name.meanings().skip(1).map(Some).collect()
        }
        Some(name) => name.meanings().map(Some).collect(),
        None => vec![None],
    });
    let mut found = Vec::new();
    for &callee in &callees {
        for &created in &created {
            found.push(resolve_call_site(ctx, call, callee, created, resolver));
        }
    }
    if !is_guess && !names.into_iter().flatten().any(has_default) {
        return found.swap_remove(0);
    }
    // A call site has either only targets that get a `self` or only others. What the name is bound
    // to comes first.
    let has_targets = |found: &&(CallResolution, bool)| !found.0.targets().is_empty();
    let binds_self = found.iter().find(has_targets).is_some_and(|found| found.1);
    let targets: BTreeSet<FuncId> = (found.iter())
        .filter(|found| found.1 == binds_self)
        .flat_map(|(resolution, _)| resolution.targets().iter().copied())
        .collect();
    let resolution = if targets.is_empty() {
        CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct)
    } else {
        CallResolution::Guessed {
            targets: targets.into_iter().collect(),
            certain: false,
        }
    };
    (resolution, binds_self)
}

fn resolve_call_site(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    callee: Option<CalleeMeaning<'_>>,
    created: Option<CalleeMeaning<'_>>,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, bool) {
    let file = ctx.file;
    let current_class = ctx.current_class;
    let nested_map = ctx.nested_map;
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

    let Some(callee) = callee else {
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

    let name = callee.outside();
    let local_imports = ctx.imports.of(callee);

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
        && created.is_none()
        && call.method_name.is_none()
    {
        if callee.start != NameStart::Default
            && let Some(&nfid) = nested_map.and_then(|nested| nested.get(callee.text))
        {
            return (CallResolution::Resolved(vec![nfid]), false);
        }
        if let Some(entity) = resolver.resolve_callee(file, callee, ctx.imports) {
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
    if (call.receiver_is_super || created.is_some_and(|name| name.text == "super"))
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
    if let Some(entity) = resolver.resolve_callee(file, callee, ctx.imports) {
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
        && let Some(ResolvedEntity::Class(cid)) = resolver.resolve_callee(file, object, ctx.imports)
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
    if let (Some(created), Some(mname)) = (created, &call.method_name)
        && let Some(ResolvedEntity::Class(cid)) =
            resolver.resolve_callee(file, created, ctx.imports)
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
    missing_modules: FxHashSet<String>,
}

struct PyResolver<'a> {
    modules: &'a PythonModules,
    /// Modules that were looked for and are not in the project.
    missing: &'a mut FxHashSet<String>,
    file_exports: &'a FxHashMap<FileId, PyFileExportTable>,
    file_top_classes: &'a FxHashMap<FileId, BTreeMap<String, ClassId>>,
    file_top_funcs: &'a FxHashMap<FileId, BTreeMap<String, FuncId>>,
    file_bindings: &'a FxHashMap<FileId, BTreeMap<String, ModuleBinding>>,
    file_wildcards: &'a FxHashMap<FileId, Vec<(usize, Option<String>)>>,
    incomplete: &'a mut FxHashSet<IncompleteSiteKey>,
}

const MAX_RESOLVE_DEPTH: u32 = 16;

impl<'a> PyResolver<'a> {
    /// The module an import in `file` names.
    fn imported_module(
        &mut self,
        file: FileId,
        level: usize,
        module: Option<&str>,
    ) -> Option<PythonModule> {
        let module = module.unwrap_or("");
        let (name, found) = match level {
            0 => (module.to_string(), self.modules.find_likely(file, module)),
            _ => self.modules.relative(file, level, module)?,
        };
        if found.is_none() {
            self.missing.insert(name);
        }
        found
    }

    /// `module.name`, or a module of that name in the package.
    fn resolve_in_module(
        &mut self,
        module: PythonModule,
        name: &str,
        depth: u32,
    ) -> Option<ResolvedEntity> {
        if let Some(file) = module.file
            && let Some(found) = self.resolve_attr_in_file(file, name, depth)
        {
            return Some(found);
        }
        let child = self.modules.child(&module, name)?;
        child.file.map(ResolvedEntity::Module)
    }

    /// What the name of a callee means in the function it is called in.
    fn resolve_callee(
        &mut self,
        file: FileId,
        callee: CalleeMeaning<'_>,
        imports: VisibleImports<'_>,
    ) -> Option<ResolvedEntity> {
        self.resolve_dotted_in_file(file, callee.outside()?, Some(imports.of(callee)), 0)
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
                let head = self.resolve_binding(file, b, depth + 1)?;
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

    /// What a name that `file` imports is.
    fn resolve_binding(
        &mut self,
        file: FileId,
        binding: ModuleBinding,
        depth: u32,
    ) -> Option<ResolvedEntity> {
        let is_importlib = |name: &str| name == "importlib" || name.starts_with("importlib.");
        match binding {
            ModuleBinding::ModuleRef(module) if is_importlib(&module) => {
                Some(ResolvedEntity::DynamicReflection)
            }
            ModuleBinding::ModuleRef(module) => {
                let module = self.imported_module(file, 0, Some(&module))?;
                module.file.map(ResolvedEntity::Module)
            }
            ModuleBinding::FromRef {
                level: 0, module, ..
            } if module.as_deref().is_some_and(is_importlib) => {
                Some(ResolvedEntity::DynamicReflection)
            }
            ModuleBinding::FromRef {
                level,
                module,
                attr,
            } => {
                let module = self.imported_module(file, level, module.as_deref())?;
                self.resolve_in_module(module, &attr, depth)
            }
        }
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
                        let sub_file = self.modules.child_of(mod_file, seg)?.file?;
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
            return self.resolve_binding(file, binding, depth + 1);
        }

        // Wildcard imports `from m import *` honoring static `__all__`!
        let wildcards = self.file_wildcards.get(&file).cloned().unwrap_or_default();
        // The last one that has the name replaces the others.
        for (level, module) in wildcards.into_iter().rev() {
            let target = self.imported_module(file, level, module.as_deref());
            let Some(target_file) = target.and_then(|module| module.file) else {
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

/// Notes where modules that the project lacks would have been, so that watching sees them come.
fn probe_missing_modules(
    modules: &FxHashSet<String>,
    roots: &[String],
    probe: &mut dyn PathExistenceProbe,
    probed_missing_paths: &mut BTreeSet<String>,
) {
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for module in modules.iter().filter(|module| !module.is_empty()) {
        let rel = module.replace('.', "/");
        for root in roots {
            let prefix = if root.is_empty() {
                String::new()
            } else {
                format!("{root}/")
            };
            candidates.insert(format!("{prefix}{rel}/__init__.py"));
            candidates.insert(format!("{prefix}{rel}.py"));
        }
    }
    for candidate in candidates {
        if !probe.exists(&candidate) {
            probed_missing_paths.insert(candidate);
        }
    }
}

/// Discovers Python import roots using explicit flags or reported heuristics
/// (`pyproject.toml`, `setup.py`, `src/`, scan root).
pub(crate) fn resolve_python_roots<'a>(
    rel_paths: impl Iterator<Item = &'a str>,
    config: &PythonIndexConfig,
    files_by_path: &BTreeMap<String, FileId>,
    probe: &mut dyn PathExistenceProbe,
    probed_missing_paths: &mut BTreeSet<String>,
) -> Vec<PythonRoot> {
    if !config.explicit_roots.is_empty() {
        let mut out: Vec<PythonRoot> = Vec::new();
        for r in &config.explicit_roots {
            let dir = normalize_rel_path(r);
            if out.iter().all(|root| root.dir != dir) {
                let kind = RootKind::Explicit;
                out.push(PythonRoot { dir, kind });
            }
        }
        add_own_folders(&mut out, files_by_path);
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
    for rel_path in rel_paths {
        if let Some((dir, _)) = rel_path.rsplit_once('/') {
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
    non_pkg_ancestors.retain(|dir| !roots.contains(dir));
    let root = |kind| move |dir| PythonRoot { dir, kind };
    let projects = roots.into_iter().map(root(RootKind::Project));
    let folders = non_pkg_ancestors.into_iter().map(root(RootKind::Folder));
    let mut roots = projects.chain(folders).collect();
    add_own_folders(&mut roots, files_by_path);
    roots
}

/// Adds the folders with programs that are no root yet.
fn add_own_folders(roots: &mut Vec<PythonRoot>, files_by_path: &BTreeMap<String, FileId>) {
    let known: FxHashSet<String> = roots.iter().map(|root| root.dir.clone()).collect();
    let folders: BTreeSet<&str> = files_by_path
        .keys()
        .map(|path| path.rsplit_once('/').map_or("", |(dir, _)| dir))
        .filter(|dir| !files_by_path.contains_key(&format!("{dir}/__init__.py")))
        .chain([""])
        .filter(|dir| !known.contains(*dir))
        .collect();
    let kind = RootKind::Own;
    roots.extend(folders.into_iter().map(|dir| PythonRoot {
        dir: dir.to_string(),
        kind,
    }));
}

pub(crate) fn path_to_module_name(rel_path: &str, root: &str) -> Option<(String, bool)> {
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
    use octo_core::LanguageId;

    fn parse_import_statement(text: &str) -> Vec<PyImport> {
        let ast = crate::parse_and_lower_file(FileId(0), LanguageId::Python, text.into()).ast;
        import_statement(&ast, ast.child_ids(ast.root)[0])
    }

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
