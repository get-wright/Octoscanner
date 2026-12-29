//! Standalone Python `ProgramIndex` / `LanguageIndexAdapter` per ADR 0002 and ADR 0004.
//!
//! Resolves explicit `--python-root` paths or heuristic roots (`pyproject.toml`, `setup.py`,
//! `src/`, scan root), absolute/relative imports, aliases, `__init__.py` re-exports,
//! `from m import *` honoring static `__all__`, direct calls, and methods on locally known
//! receiver classes via static C3 MRO — without ever invoking a Python interpreter.

use crate::LoweredFile;
use crate::chain::subtree;
use crate::names::{Held, ImportFacts, Meanings};
use crate::nesting::{InnerCall, inner_call_sites, inner_calls};
use crate::python_cfg::{assignment_parts, is_annotation, param_defaults};
use crate::python_modules::{PythonModules, PythonRoot, RootKind};
use crate::python_names::{PythonExports, Wrapper, class_of_body, string_list, wrapped_function};
use crate::python_resolve::{
    DottedName, Lead, ModuleNames, Origin, Other, PyResolver, ResolvedEntity,
};
use crate::vocab;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, CallInstr, CallResolution, CallSiteKey,
    CallSiteMeta, CallTarget, CallableId, ContainerKind, FileCfgs, FileId, FileSymbols, FuncId,
    FuncMeta, FunctionCfg, IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey, JumpKind,
    LanguageId, LoopKind, NormalizedAst, OriginSpan, PathExistenceProbe, ProgramModel, Rval,
    RvalKind, ScopeId, SelfArg, SelfArgs, SymbolId, VarBase, Vocab,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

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

/// The name of a class, its bases, methods and attributes, and whether it is decorated.
type ClassExport = (
    String,
    Vec<DottedName>,
    Vec<String>,
    Arc<PyAttributes>,
    bool,
);

/// What the names of a class are. A big project has thousands of these maps, so they are shared.
type PyAttributes = BTreeMap<String, PyAttribute>;

/// Zero-offset semantic export summary for ADR 0005 Early Cutoff #1.
///
/// In-body edits that do not alter imports, `__all__`, module aliases, class
/// hierarchies, method names, or function signatures compare equal and skip
/// `ProgramIndex` / `CallGraph` rebuilds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileExportSummary {
    pub rel_path: String,
    pub language: LanguageId,
    pub(crate) exports: Arc<PythonExports>,
    pub has_module_getattr: bool,
    pub module_aliases: BTreeMap<String, DottedName>,
    pub classes: Vec<ClassExport>,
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
    pub(crate) exports: Arc<PythonExports>,
    /// True when the module defines a top-level `def __getattr__(...)` (PEP 562).
    pub has_module_getattr: bool,
    /// The names of the module that `name = other` makes another name for something at its end.
    pub module_aliases: BTreeMap<String, DottedName>,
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
    /// The names that something in this file writes on an object or a class, as in `a.name = b`.
    pub written: BTreeSet<String>,
    /// Site-deduplicated completeness diagnostics discovered during extraction.
    pub incomplete: Vec<IncompleteSiteKey>,
}

impl FileIndexSummary {
    /// Extracts the zero-offset [`FileExportSummary`] for ADR 0005 Early Cutoff #1.
    pub fn export_summary(&self) -> FileExportSummary {
        let classes = self
            .classes
            .iter()
            .map(|c| {
                (
                    c.name.clone(),
                    c.bases.clone(),
                    c.methods.keys().cloned().collect(),
                    c.attributes.clone(),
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
            exports: Arc::clone(&self.exports),
            has_module_getattr: self.has_module_getattr,
            module_aliases: self.module_aliases.clone(),
            classes,
            top_funcs,
        }
    }

    /// Returns `true` when two summaries of the same file have identical exported interface
    /// and callable/class table structure ignoring source byte offsets, call-site `IlNodeId`s,
    /// in-body calls, local bindings, and incomplete spans.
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
            || self.written != other.written
            || self.funcs.len() != other.funcs.len()
        {
            return false;
        }
        for (a, b) in self.classes.iter().zip(other.classes.iter()) {
            if a.name != b.name
                || a.bases != b.bases
                || a.methods != b.methods
                || a.lambdas != b.lambdas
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
                || a.is_class_method != b.is_class_method
                || a.is_static_method != b.is_static_method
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
    pub bases: Vec<DottedName>,
    pub methods: BTreeMap<String, CallableId>,
    /// The lambdas written in its body, not in a method or a nested class, by what `attributes`
    /// have them as.
    pub lambdas: BTreeMap<String, CallableId>,
    /// What its names are at the end of its body, but for those that are surely a method.
    pub attributes: Arc<PyAttributes>,
    pub origin: OriginSpan,
    pub is_decorated: bool,
}

/// What a name of a class is at the end of its body. For `None`, `values` is empty and `is_own` false.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PyAttribute {
    /// What assignments make it another name for.
    pub values: Box<[DottedName]>,
    /// Whether it may be something else as well, such as a method.
    pub is_own: bool,
    /// Whether a way through the body does not bind it.
    pub may_be_missing: bool,
}

impl PyAttribute {
    /// Whether nothing is known of what it is.
    fn is_unknown(&self) -> bool {
        self.is_own && self.values.is_empty()
    }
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
    /// Also `__init_subclass__` and `__class_getitem__`, which are so without a decorator.
    pub is_class_method: bool,
    /// Also `__new__`, which is so without a decorator.
    pub is_static_method: bool,
    pub is_module: bool,
    pub origin: OriginSpan,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalBindingFact {
    /// `var = Callee(...)` (constructor call or function call).
    AssignCall {
        var: SymbolId,
        callee_name: Arc<DottedName>,
        /// If `callee_name` resolves to a class, `var` has that class.
        /// True when `callee` is `super()` (used for `super().method()`).
        is_super: bool,
    },
    /// `dst = src` (variable copy).
    CopyVar { dst: SymbolId, src: SymbolId },
    /// `var` is parameter `self` (param 0) of a method.
    IsSelf { var: SymbolId },
    /// `var` is parameter `param_idx` with a simple type annotation.
    ParamHint {
        var: SymbolId,
        type_name: DottedName,
    },
}

#[derive(Clone, Debug)]
pub struct PyCallHint {
    pub instr: IlNodeId,
    pub origin: OriginSpan,
    pub callee_name: Option<Arc<DottedName>>,
    pub is_dynamic: bool,
    pub receiver_var: Option<SymbolId>,
    pub receiver_is_super: bool,
    pub receiver_is_self_attr: Option<String>,
    pub receiver_dotted: Option<Arc<DottedName>>,
    pub method_name: Option<String>,
    /// The packages of the entries that explain the call. See
    /// [`Vocab::explaining_package`].
    pub explained_by: Option<Box<octo_core::library::LibraryPackages>>,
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

/// Extracts a lightweight [`FileIndexSummary`] from one parsed Python file, read without
/// the rest of its project, and its lowered CFGs.
pub fn extract_file_index_summary(
    file_id: FileId,
    rel_path: &str,
    lowered: &LoweredFile,
    cfgs: &FileCfgs,
    vocab: &Vocab,
) -> FileIndexSummary {
    let ast = &lowered.ast;
    let exports = match &lowered.imports {
        Some(ImportFacts::Python(imports)) => Arc::clone(&imports.exports),
        _ => Arc::default(),
    };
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
        exports,
        has_module_getattr: false,
        module_aliases: BTreeMap::new(),
        classes: Vec::new(),
        top_classes: BTreeMap::new(),
        top_funcs: BTreeMap::new(),
        top_lambdas: BTreeMap::new(),
        funcs: Vec::new(),
        written: written_names(ast),
        incomplete: cfgs.incomplete.clone(),
    };

    let names = CalleeNames::new(lowered, cfgs, &cfg_by_span, vocab);
    summary.module_aliases = names.of_module();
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
            is_class_method: false,
            is_static_method: false,
            is_module: true,
            origin: mod_cfg.origin,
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
                is_class_method: false,
                is_static_method: false,
                is_module: false,
                origin: cfg.origin,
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
            if string_list(self.ast, rhs).is_none() {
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
        let mut bases: Vec<DottedName> = Vec::new();
        let mut body: Option<AstNodeId> = None;

        for &k in &kids {
            let kn = self.ast.node(k);
            if class_name.is_none() && kn.kind == AstNodeKind::Identifier {
                class_name = Some(self.ast.node_text(k).to_string());
            } else if kn.kind == AstNodeKind::Block {
                body = Some(k);
            } else if class_name.is_some()
                && body.is_none()
                && let Some(base) = self.names.dotted(k)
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
            lambdas: BTreeMap::new(),
            attributes: Arc::default(),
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
        let class = &mut self.summary.classes[class_idx];
        let mut attributes = self.names.of_class(class_id);
        for id in body.into_iter().flat_map(|body| subtree(self.ast, body)) {
            let node = self.ast.node(id);
            if node.kind == AstNodeKind::Lambda
                && class_of_body(self.ast, id) == Some(class_id)
                && let Some(&lambda) = self.cfg_by_span.get(&node.span)
            {
                class.lambdas.insert(lambda_name(lambda), lambda);
            }
        }
        let methods = &class.methods;
        attributes.retain(|name, attribute| {
            attribute.may_be_missing || !attribute.is_unknown() || !methods.contains_key(name)
        });
        class.attributes = Arc::new(attributes);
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
            .map(|pn| extract_param_type_hints(self.names, pn))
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

        let in_class = fn_name.as_deref().filter(|_| is_method);
        let implicit_class_method =
            matches!(in_class, Some("__init_subclass__" | "__class_getitem__"));
        let has = |decorator| is_decorated && has_decorator(self.ast, fn_id, decorator);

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
            is_class_method: implicit_class_method || has("classmethod"),
            is_static_method: in_class == Some("__new__") || has("staticmethod"),
            is_module: false,
            origin: self.ast.origin_span(fn_id),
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

fn has_decorator(ast: &NormalizedAst, function: AstNodeId, name: &str) -> bool {
    let decorated = ast.node(function).parent.map(|id| ast.child_ids(id));
    let mut parts = decorated.into_iter().flatten();
    parts.any(|&part| ast.node_text(part).trim_start_matches('@').trim() == name)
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

fn extract_param_type_hints(
    names: &CalleeNames<'_>,
    params_node: AstNodeId,
) -> Vec<(usize, DottedName)> {
    let ast = names.ast;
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
                    && let Some(tname) = names.dotted(inner)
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

pub(crate) fn dotted_expr_name(ast: &NormalizedAst, id: AstNodeId) -> Option<String> {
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

/// The parameters of a list with a default value that is a name: `(parameter, value, its text)`.
pub(crate) fn named_defaults(
    ast: &NormalizedAst,
    params: AstNodeId,
) -> impl Iterator<Item = (AstNodeId, AstNodeId, String)> {
    param_defaults(ast, params)
        .filter_map(|(param, value)| Some((param, value, dotted_expr_name(ast, value)?)))
}

/// Stands among the written names for one that the code does not tell.
const ANY_NAME: &str = "*";

/// The name that a call writes on an object or a class, if it does. `setattr`, `type.__setattr__`
/// and `thing.__setattr__` all get it before the value, and those that delete it get it last.
/// `vars` gives a dictionary with all names, which can be written to. Returns the name of the
/// function as well.
fn name_written_by_call<'a>(
    ast: &'a NormalizedAst,
    call: &[AstNodeId],
) -> Option<(AstNodeId, &'a str)> {
    let (&callee, args) = call.split_first()?;
    let function = match ast.node(callee).kind {
        AstNodeKind::Attribute => *ast.child_ids(callee).last()?,
        _ => callee,
    };
    let name = match ast.node_text(function) {
        "setattr" | "__setattr__" => args.iter().nth_back(1),
        "delattr" | "__delattr__" => args.last(),
        "vars" | "locals" => None,
        _ => return None,
    };
    let text = name.and_then(|&name| {
        let text = ast.node_text(name).strip_prefix(['"', '\''])?;
        let text = text.strip_suffix(['"', '\''])?;
        // Not a name are `"sh" + "ow"`, a text with an escape, and `"module.Class.show"`.
        (!text.contains(['"', '\'', '\\', '.'])).then_some(text)
    });
    Some((function, text.unwrap_or(ANY_NAME)))
}

/// The names that something writes on an object or a class: what an assignment, `for`, `with` or
/// `del` writes to as `object.name`, and what [`name_written_by_call`] finds. Code that uses a
/// `__dict__`, or one of those functions other than by a call of its name, may write any.
fn written_names(ast: &NormalizedAst) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    // Where one of the functions that write a name is mentioned, and where that is no use of it as a
    // value: a call of it, or a `def` of that name.
    let (mut mentioned, mut no_value) = (Vec::new(), FxHashSet::default());
    for at in 0..ast.nodes.len() {
        let id = AstNodeId(at as u32);
        let (node, children) = (ast.node(id), ast.child_ids(id));
        let targets = match (node.kind, node.detail) {
            (AstNodeKind::Assign, _) | (AstNodeKind::Loop, AstNodeDetail::Loop(LoopKind::For)) => {
                children.get(..1)
            }
            (AstNodeKind::Container, AstNodeDetail::Container(ContainerKind::AsPattern)) => {
                children.get(1..)
            }
            (AstNodeKind::Delete, _) => Some(children),
            (AstNodeKind::Call, _) => {
                if let Some((function, name)) = name_written_by_call(ast, children) {
                    no_value.insert(function);
                    names.insert(name.to_string());
                }
                None
            }
            (AstNodeKind::FunctionDef, _) => {
                no_value.extend(children.first());
                None
            }
            (AstNodeKind::Identifier, _) => {
                if matches!(
                    ast.node_text(id),
                    "setattr" | "__setattr__" | "delattr" | "__delattr__" | "__dict__"
                ) {
                    mentioned.push(id);
                }
                None
            }
            _ => None,
        };
        let mut targets = targets.unwrap_or_default().to_vec();
        while let Some(target) = targets.pop() {
            match ast.node(target).kind {
                AstNodeKind::Attribute => {
                    let name = ast.child_ids(target).last();
                    names.extend(name.map(|&name| ast.node_text(name).to_string()));
                }
                // `a.name[0] = b` and `a.name.other = b` do not write `name`.
                AstNodeKind::Subscript | AstNodeKind::Call => {}
                _ => targets.extend_from_slice(ast.child_ids(target)),
            }
        }
    }
    if mentioned.iter().any(|id| !no_value.contains(id)) {
        names.insert(ANY_NAME.to_string());
    }
    names
}

/// What a lambda of a class body goes by among values: no Python name can be this.
fn lambda_name(lambda: CallableId) -> String {
    format!("<lambda {}>", lambda.0)
}

/// Finds out what the names in a file may stand for.
struct CalleeNames<'a> {
    ast: &'a NormalizedAst,
    meanings: &'a Meanings,
    symbols: &'a FileSymbols,
    /// The functions and lambdas of the file, by where they are written.
    cfg_by_span: &'a FxHashMap<ByteSpan, CallableId>,
    /// What is known of library functions.
    vocab: &'a Vocab,
}

impl<'a> CalleeNames<'a> {
    fn new(
        lowered: &'a LoweredFile,
        cfgs: &'a FileCfgs,
        cfg_by_span: &'a FxHashMap<ByteSpan, CallableId>,
        vocab: &'a Vocab,
    ) -> Self {
        Self {
            vocab,
            cfg_by_span,
            ast: &lowered.ast,
            meanings: &lowered.meanings,
            symbols: &cfgs.symbols,
        }
    }

    /// Whether a call that an inner function takes may go elsewhere as well.
    fn may_leave_function(&self, call: &CallInstr) -> bool {
        let CallTarget::Direct { origin_ast, .. } = call.callee else {
            return false;
        };
        origin_ast.is_some_and(|callee| {
            let first = self.first(callee);
            self.meanings.imports.contains_key(&first)
                || self.meanings.values.contains_key(&first)
                || self.meanings.older.contains_key(&first)
        })
    }

    /// The first part of a dotted name.
    fn first(&self, name: AstNodeId) -> AstNodeId {
        let mut first = name;
        while let (AstNodeKind::Attribute, &[object, ..]) =
            (self.ast.node(first).kind, self.ast.child_ids(first))
        {
            first = object;
        }
        first
    }

    /// Whether `first` is a variable of a function, which hides a name of the module.
    fn is_local(&self, first: AstNodeId) -> bool {
        self.symbols.symbol_for_node(first).is_some_and(|symbol| {
            let info = self.symbols.symbol(symbol);
            let scope = |id: ScopeId| &self.symbols.scopes[id.0 as usize];
            let callable = scope(info.scope).callable;
            // The body of a class sees the name of the module until it assigns its own.
            let around = scope(info.scope).parent.and_then(|id| scope(id).callable);
            let is_in_class = callable.is_some() && callable == around;
            !info.is_global && !is_in_class
        })
    }

    fn name(&self, text: &str, callee: Option<AstNodeId>) -> DottedName {
        let first = callee.map(|callee| self.first(callee));
        let first = first.filter(|&first| self.ast.node(first).kind == AstNodeKind::Identifier);
        let Some(first) = first else {
            // A value without a name.
            return DottedName {
                text: text.to_string(),
                meaning: None,
                other: Other::Local,
                is_own: true,
                values: Vec::new(),
                object: None,
                wrapper: None,
                older: None,
            };
        };
        let mut name = self.without_values(first, text);
        name.older = self.older_name(first, text).map(Arc::new);
        if let Some(held) = self.meanings.values.get(&first) {
            (name.values, name.is_own) = self.values(held, attributes_of(text));
        }
        name
    }

    /// The name `text`, which starts at `first`, by what it also was when the module loaded, if
    /// that is anything that can be called.
    fn older_name(&self, first: AstNodeId, text: &str) -> Option<DottedName> {
        let older = self.meanings.older.get(&first)?;
        let mut name = self.without_values(first, text);
        name.meaning.clone_from(&older.meaning);
        (name.values, name.is_own) = self.values(&older.held, attributes_of(text));
        (name.is_own || !name.values.is_empty() || name.meaning.is_some()).then_some(name)
    }

    /// The name `text`, which starts at `first`, without what assignments say about it.
    fn without_values(&self, first: AstNodeId, text: &str) -> DottedName {
        DottedName {
            text: text.to_string(),
            meaning: self.meanings.imports.get(&first).cloned(),
            other: match self.is_local(first) {
                true => Other::Local,
                false => Other::Module,
            },
            is_own: true,
            values: Vec::new(),
            object: self.symbols.symbol_for_node(first),
            wrapper: None,
            older: None,
        }
    }

    /// The names that a variable with these values stands for if `attributes` are read from it, and
    /// whether it may be something else. A value may be a variable that has values itself.
    fn values(&self, held: &Held, attributes: &str) -> (Vec<DottedName>, bool) {
        let is_own = held.other;
        let mut names = Vec::new();
        let mut seen = FxHashSet::default();
        let mut pending = vec![(held, attributes.to_string(), None)];
        while let Some((held, attributes, outer)) = pending.pop() {
            for &value in &held.values {
                let wrapped = wrapped_function(self.ast, value);
                let wrapper = outer.or(wrapped.map(|(wrapper, _)| wrapper));
                let value = wrapped.map_or(value, |(_, function)| function);
                let node = self.ast.node(value);
                if node.kind == AstNodeKind::Lambda {
                    let lambda = self.cfg_by_span.get(&node.span);
                    names.extend(lambda.map(|&lambda| DottedName {
                        // Like a function of the module, so that a call of what holds it is followed.
                        other: Other::Module,
                        ..self.name(&lambda_name(lambda), None)
                    }));
                    continue;
                }
                // `None` cannot be called.
                let Some(text) = dotted_expr_name(self.ast, value) else {
                    continue;
                };
                if seen.len() == MAX_VALUE_NAMES {
                    return (names, true);
                }
                if !seen.insert((value, attributes.clone(), wrapper)) {
                    continue;
                }
                let first = self.first(value);
                let mut name = self.without_values(first, &text).with(&attributes);
                name.wrapper = wrapper;
                if let Some(held) = self.meanings.values.get(&first) {
                    name.is_own = held.other;
                    pending.push((held, attributes_of(&name.text).to_string(), wrapper));
                }
                if name.is_own || name.meaning.is_some() {
                    names.push(name);
                }
            }
        }
        (names, is_own)
    }

    /// A name written as an expression, `a.b`.
    fn dotted(&self, id: AstNodeId) -> Option<DottedName> {
        let text = dotted_expr_name(self.ast, id)?;
        Some(self.name(&text, Some(id)))
    }

    /// The names of the module that are another name for something at its end.
    fn of_module(&self) -> BTreeMap<String, DottedName> {
        self.stand_for(&self.meanings.of_module)
    }

    /// The same for the names that the body of `class` binds.
    fn of_class(&self, class: AstNodeId) -> BTreeMap<String, PyAttribute> {
        // A class that the walk cannot take apart, for a syntax error, has no entry.
        let of_class = self.meanings.of_classes.get(&class).into_iter().flatten();
        let attributes = of_class.map(|(name, of_class)| {
            let (values, is_own) = self.values_elsewhere(&of_class.held);
            let attribute = PyAttribute {
                values: values.into(),
                is_own,
                may_be_missing: of_class.may_be_missing,
            };
            (name.to_string(), attribute)
        });
        attributes.collect()
    }

    /// The values without attributes for other files. The variables of this file say nothing there.
    fn values_elsewhere(&self, held: &Held) -> (Vec<DottedName>, bool) {
        let (mut values, is_own) = self.values(held, "");
        for value in &mut values {
            value.object = None;
        }
        (values, is_own)
    }

    /// What names that other files see stand for.
    fn stand_for(&self, names: &BTreeMap<Box<str>, Held>) -> BTreeMap<String, DottedName> {
        let names = names.iter().map(|(name, held)| {
            let (values, is_own) = self.values_elsewhere(held);
            let name = DottedName {
                text: name.to_string(),
                meaning: None,
                other: Other::Module,
                is_own,
                values,
                object: None,
                wrapper: None,
                older: None,
            };
            (name.text.clone(), name)
        });
        names.collect()
    }
}

/// More names than these are not followed for one use of a variable.
const MAX_VALUE_NAMES: usize = 64;

/// What is read from the first name of `a.b.c`.
fn attributes_of(text: &str) -> &str {
    text.split_once('.')
        .map_or("", |(_, attributes)| attributes)
}

fn extract_cfg_facts(
    cfg: &FunctionCfg,
    names: &CalleeNames<'_>,
    self_param: Option<SymbolId>,
    param_hints: &[(usize, DottedName)],
) -> (Vec<LocalBindingFact>, Vec<PyCallHint>) {
    let mut bindings = Vec::new();
    let mut calls = Vec::new();
    // A function calls the same name again and again.
    let mut known: BTreeSet<Arc<DottedName>> = BTreeSet::new();
    let mut share = |name: DottedName| {
        let shared = known.get(&name).cloned();
        shared.unwrap_or_else(|| {
            let name = Arc::new(name);
            known.insert(Arc::clone(&name));
            name
        })
    };
    let mut temp_call_callee: FxHashMap<octo_core::TempId, (Arc<DottedName>, bool)> =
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
                IlInstrKind::Call(call)
                    if cfg.nesting.runs.contains_key(&instr.id)
                        && !names.may_leave_function(call) => {}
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
                                Some(share(names.name(name, *origin_ast))),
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
                        explained_by: names.vocab.explaining_package(cfg, call),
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
    temp_call_callee: &FxHashMap<octo_core::TempId, (Arc<DottedName>, bool)>,
    super_vars: &FxHashSet<SymbolId>,
) -> (
    Option<SymbolId>,
    bool,
    Option<String>,
    Option<Arc<DottedName>>,
) {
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

/// The identifiers that an import statement binds, which are not known for `*`.
pub(crate) fn imported_names(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> impl Iterator<Item = AstNodeId> {
    let (_, entries) = import_parts(ast, id).unwrap_or_default();
    entries.iter().filter_map(|&entry| {
        // The alias, or `a` of `a.b`.
        let mut name = match *ast.child_ids(entry) {
            [name, alias] if ast.node(name).kind == AstNodeKind::Import => alias,
            _ => entry,
        };
        while ast.node(name).kind != AstNodeKind::Identifier {
            name = *ast.child_ids(name).first()?;
        }
        Some(name)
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
pub(crate) struct ClassId(usize);

#[derive(Clone, Debug)]
struct GlobalClassInfo {
    file: FileId,
    raw_bases: Vec<DottedName>,
    /// The classes that each base may be.
    resolved_bases: Vec<Vec<ClassId>>,
    methods: BTreeMap<String, FuncId>,
    lambdas: BTreeMap<String, FuncId>,
    attributes: Arc<PyAttributes>,
    origin: OriginSpan,
}

impl GlobalClassInfo {
    /// Whether an assignment surely decides what the name is, which `show = staticmethod(show)`,
    /// `show = make()` and one in a branch do not.
    fn assigns(&self, name: &str) -> bool {
        let assigned = self.attributes.get(name).filter(|value| !value.is_own);
        assigned.is_some_and(|new| new.values.iter().all(|value| value.text != name))
    }

    /// The method that the name is at the end of the body.
    fn method(&self, name: &str) -> Option<FuncId> {
        let method = self.methods.get(name).filter(|_| !self.assigns(name));
        method.copied()
    }

    /// Whether the class has something by that name, which may be so on some ways only.
    fn has(&self, name: &str) -> bool {
        self.methods.contains_key(name) || self.attributes.contains_key(name)
    }

    /// Whether all that is known of the name is that an assignment binds it.
    fn is_unknown(&self, name: &str) -> bool {
        let attribute = self.attributes.get(name);
        !self.methods.contains_key(name) && attribute.is_some_and(PyAttribute::is_unknown)
    }

    /// Whether no base class is asked for the name: every way through the body binds it, to a `def`
    /// or to something that is known. The latter may only be a default if the name `is_written`.
    fn hides(&self, name: &str, is_written: bool) -> bool {
        let attribute = self.attributes.get(name);
        !attribute.is_some_and(|value| value.may_be_missing)
            && (self.methods.contains_key(name) || !is_written && self.assigns(name))
    }
}

/// What the classes of the project have by a name.
#[derive(Clone, Debug, Default)]
struct MemberNames {
    methods: FxHashSet<String>,
    /// Those that the body of a class assigns.
    assigned: FxHashSet<String>,
    class_methods: FxHashSet<FuncId>,
    static_methods: FxHashSet<FuncId>,
    /// The functions that have a decorator.
    decorated: FxHashSet<FuncId>,
    /// The lambdas of class bodies.
    lambdas: FxHashSet<FuncId>,
    /// What the files write on an object or a class, see [`written_names`].
    written: FxHashSet<String>,
    /// Each class with all that inherit from it.
    subclasses: FxHashMap<ClassId, Vec<ClassId>>,
}

impl MemberNames {
    /// Whether something may write the name on an object or a class.
    fn is_written(&self, name: &str) -> bool {
        self.written.contains(name) || self.written.contains(ANY_NAME)
    }
}

/// Persistent export/class/import index state retained alongside [`ProgramModel`] to support
/// O(calls-in-file) single-file call-graph patching on ADR 0005 Early Cutoff #1 hits.
#[derive(Clone, Debug)]
pub struct PythonIndexState {
    roots: Vec<String>,
    modules: PythonModules,
    names: FxHashMap<FileId, ModuleNames>,
    classes: Vec<GlobalClassInfo>,
    file_class_ids: FxHashMap<FileId, Vec<ClassId>>,
    method_orders: FxHashMap<ClassId, MethodOrders>,
    member_names: MemberNames,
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
            names: &self.names,
            incomplete,
            known: BTreeMap::new(),
        };

        let mut sites = Vec::new();
        resolve_file_calls_with_resolver(
            &self.classes,
            &self.method_orders,
            &self.member_names,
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
                names: &self.names,
                incomplete: &mut incomplete,
                known: BTreeMap::new(),
            };
            resolve_file_calls_with_resolver(
                &self.classes,
                &self.method_orders,
                &self.member_names,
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
    method_orders: &FxHashMap<ClassId, MethodOrders>,
    member_names: &MemberNames,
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
    // Those that may also hold something of an unknown class.
    let mut guessed_vars: FxHashSet<SymbolId> = FxHashSet::default();
    for f in &s.funcs {
        let Some(&caller_fid) = local_to_func.get(&(s.file_id, f.callable)) else {
            continue;
        };
        let current_class = file_func_class.get(&caller_fid).copied();
        let nested_map = file_func_nested.get(&caller_fid);

        // Compute flow-insensitive local receiver class sets (bounded fixed-point for copies).
        // Those a variable may also be of by older values of names: for [`add_targets`] only.
        let mut older_classes: FxHashMap<SymbolId, BTreeSet<ClassId>> = FxHashMap::default();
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
                    for class in classes_of(&resolver.leads(s.file_id, type_name)) {
                        var_classes.entry(*var).or_default().insert(class);
                    }
                }
                LocalBindingFact::AssignCall {
                    var,
                    callee_name,
                    is_super,
                } if !*is_super => {
                    let objects = Objects {
                        classes,
                        method_orders,
                        member_names,
                        var_classes: &var_classes,
                        outer_classes: &classes_in_file,
                        max_poly,
                        steps: MAX_CLASS_STEPS,
                    };
                    let leads = objects.leads(s.file_id, callee_name, resolver);
                    if let Some(older) = &callee_name.older {
                        for class in classes_of(&objects.leads(s.file_id, older, resolver)) {
                            older_classes.entry(*var).or_default().insert(class);
                        }
                    }
                    let found: Vec<ClassId> = classes_of(&leads).collect();
                    if found.is_empty() || found.len() < leads.len() {
                        guessed_vars.insert(*var);
                    }
                    if !found.is_empty() {
                        var_classes.entry(*var).or_default().extend(found);
                    }
                }
                LocalBindingFact::AssignCall { .. } => {}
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
        let self_var = f.local_bindings.iter().find_map(|binding| match binding {
            LocalBindingFact::IsSelf { var } => Some(*var),
            _ => None,
        });
        let class_var = self_var.filter(|&of_self| {
            (f.is_class_method || f.name.as_deref() == Some("__new__"))
                && !f.local_bindings.iter().any(|binding| match binding {
                    LocalBindingFact::AssignCall { var, .. } => *var == of_self,
                    LocalBindingFact::CopyVar { dst, .. } => *dst == of_self,
                    _ => false,
                })
        });
        let call_ctx = CallResolveCtx {
            file: s.file_id,
            current_class,
            self_var,
            class_var,
            nested_map,
            objects: Objects {
                classes,
                method_orders,
                member_names,
                var_classes: &var_classes,
                outer_classes: &classes_in_file,
                max_poly,
                steps: MAX_CLASS_STEPS,
            },
            guessed_vars: &guessed_vars,
        };
        let mut all_classes = Cow::Borrowed(&var_classes);
        for (&var, classes) in &older_classes {
            all_classes.to_mut().entry(var).or_default().extend(classes);
        }
        let older_ctx = CallResolveCtx {
            objects: Objects {
                var_classes: &all_classes,
                ..call_ctx.objects
            },
            ..call_ctx
        };
        let mut inner: BTreeMap<CallSiteKey, CallSiteMeta> =
            inner_call_sites(local_to_func, (s.file_id, f.callable), &f.inner_calls).collect();
        for call in &f.calls {
            let site_key = CallSiteKey::new(s.file_id, f.callable, call.instr);
            let inner = inner.remove(&site_key).map(|site| site.resolution);
            if call
                .explained_by
                .as_ref()
                .is_some_and(|entry| entry.overrides(&resolver.modules.own, s.file_id))
            {
                // As for an external call, keep the note if this entry only
                // describes part of the call's effects.
                let (resolution, self_args) =
                    lost_call(call, IncompleteCode::DynamicDispatchOrReflection, resolver);
                out_sites.push((
                    site_key,
                    CallSiteMeta {
                        caller: caller_fid,
                        resolution,
                        self_args,
                    },
                ));
                continue;
            }
            let mut resolved = resolve_call(&call_ctx, call, inner, resolver);
            let of_older = |var| older_classes.contains_key(&var);
            let of_older = call.receiver_var.is_some_and(of_older);
            if let Some(older) = older_call(call).or_else(|| of_older.then(|| call.clone())) {
                let older = resolve_call(&older_ctx, &older, None, resolver);
                resolved = add_targets(&call_ctx, call, resolved, older, resolver);
            }
            // After those, so that the limit on targets keeps what runs without subclasses.
            if let Some(theirs) = overrides(&call_ctx, call, resolver) {
                resolved = add_targets(&call_ctx, call, resolved, theirs, resolver);
            }
            let (resolution, self_args) = resolved;
            out_sites.push((
                site_key,
                CallSiteMeta {
                    caller: caller_fid,
                    resolution,
                    self_args,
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
                if !self.method_orders[&cid].is_complete {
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
    let mut names: FxHashMap<FileId, ModuleNames> = FxHashMap::default();
    for s in summaries {
        files_by_path.insert(s.rel_path.clone(), s.file_id);
        let of_module = ModuleNames {
            imports: Arc::clone(&s.exports),
            aliases: s.module_aliases.clone(),
            has_getattr: s.has_module_getattr,
            ..ModuleNames::default()
        };
        names.insert(s.file_id, of_module);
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

    model.own_packages = modules.own.clone();

    // 3. Assign global FuncIds and ClassIds deterministically (sorted by path, CallableId).

    let mut classes: Vec<GlobalClassInfo> = Vec::new();
    let mut file_class_ids: FxHashMap<FileId, Vec<ClassId>> = FxHashMap::default();
    let mut file_class_map: FxHashMap<(FileId, usize), ClassId> = FxHashMap::default();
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
                lambdas: BTreeMap::new(),
                attributes: Arc::clone(&cls.attributes),
                origin: cls.origin,
            });
        }
        if !cids_for_file.is_empty() {
            file_class_ids.insert(s.file_id, cids_for_file);
        }
        let of_module = names.entry(s.file_id).or_default();
        for (cname, &local_ci) in &s.top_classes {
            if let Some(&gid) = file_class_map.get(&(s.file_id, local_ci)) {
                of_module.classes.insert(cname.clone(), gid);
            }
        }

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

        for (fname, &cid) in &s.top_funcs {
            if let Some(&fid) = model.local_to_func.get(&(s.file_id, cid)) {
                of_module.funcs.insert(fname.clone(), fid);
            }
        }
        for (name, &(callable, is_only)) in &s.top_lambdas {
            if let Some(&fid) = model.local_to_func.get(&(s.file_id, callable)) {
                of_module.lambdas.insert(name.clone(), (fid, is_only));
            }
        }

        for (local_ci, cls) in s.classes.iter().enumerate() {
            if let Some(&gid) = file_class_map.get(&(s.file_id, local_ci)) {
                for (mname, &cid) in &cls.methods {
                    if let Some(&fid) = model.local_to_func.get(&(s.file_id, cid)) {
                        classes[gid.0].methods.insert(mname.clone(), fid);
                    }
                }
                for (lname, &cid) in &cls.lambdas {
                    if let Some(&fid) = model.local_to_func.get(&(s.file_id, cid)) {
                        classes[gid.0].lambdas.insert(lname.clone(), fid);
                        // So that `super()` in it finds the base classes.
                        file_func_class.insert(fid, gid);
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

    let mut missing_modules: FxHashSet<String> = FxHashSet::default();
    let mut resolver = PyResolver {
        modules: &modules,
        missing: &mut missing_modules,
        names: &names,
        incomplete: &mut incomplete_set,
        known: BTreeMap::new(),
    };

    // 4. Resolve class base lists and compute static C3 MROs.
    let mut member_names = MemberNames::default();
    for cls in &classes {
        member_names.methods.extend(cls.methods.keys().cloned());
        let assigned = cls.attributes.keys().cloned();
        member_names.assigned.extend(assigned);
        member_names.lambdas.extend(cls.lambdas.values());
    }
    for s in summaries {
        member_names.written.extend(s.written.iter().cloned());
        for function in &s.funcs {
            let Some(&id) = model.local_to_func.get(&(s.file_id, function.callable)) else {
                continue;
            };
            let kinds = [
                (function.is_class_method, &mut member_names.class_methods),
                (function.is_static_method, &mut member_names.static_methods),
                (function.is_decorated, &mut member_names.decorated),
            ];
            for (_, functions) in kinds.into_iter().filter(|(is_so, _)| *is_so) {
                functions.insert(id);
            }
        }
    }
    for cls in &mut classes {
        let file = cls.file;
        let bases = cls.raw_bases.iter();
        let bases = bases.map(|base| classes_of(&resolver.leads(file, base)).collect());
        cls.resolved_bases = bases.filter(|base: &Vec<_>| !base.is_empty()).collect();
    }

    let mut method_orders: FxHashMap<ClassId, MethodOrders> = FxHashMap::default();
    for (ci, cls) in classes.iter().enumerate() {
        let cid = ClassId(ci);
        find_method_orders(cid, &classes, &mut method_orders);
        if !method_orders[&cid].is_complete {
            resolver.incomplete.insert(IncompleteSiteKey::new(
                cls.file,
                cls.origin.range,
                IncompleteCode::UnsupportedLanguageConstruct,
                None,
            ));
        }
    }

    for class in (0..classes.len()).map(ClassId) {
        let bases: BTreeSet<ClassId> = method_orders[&class]
            .orders
            .iter()
            .flatten()
            .copied()
            .collect();
        for base in bases {
            member_names.subclasses.entry(base).or_default().push(class);
        }
    }

    // 5. Taint-independent local receiver class binding pre-pass & CallGraph finalization.
    let max_poly = config.max_polymorphic_targets.max(1) as usize;
    let state = PythonIndexState {
        roots,
        modules,
        names,
        classes,
        file_class_ids,
        method_orders,
        member_names,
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

/// The classes among what a name may stand for.
fn classes_of(leads: &[Lead]) -> impl Iterator<Item = ClassId> {
    leads.iter().filter_map(|lead| match lead.target {
        Some(ResolvedEntity::Class(class)) => Some(class),
        _ => None,
    })
}

/// The classes of the project and of the variables that a function sees.
#[derive(Copy, Clone)]
struct Objects<'a> {
    classes: &'a [GlobalClassInfo],
    method_orders: &'a FxHashMap<ClassId, MethodOrders>,
    member_names: &'a MemberNames,
    var_classes: &'a FxHashMap<SymbolId, BTreeSet<ClassId>>,
    /// Those of the functions before this one in the file, among them the functions around it.
    outer_classes: &'a FxHashMap<SymbolId, BTreeSet<ClassId>>,
    max_poly: usize,
    /// How many assignments in classes may lead from one to the next, as they may form a circle.
    steps: usize,
}

const MAX_CLASS_STEPS: usize = 4;

impl Objects<'_> {
    /// The methods called `name` that an object of `class` may have; those of its base classes if
    /// `after` skips the class itself.
    fn methods(
        &self,
        class: ClassId,
        name: &str,
        after: usize,
        resolver: &mut PyResolver<'_>,
    ) -> Vec<FuncId> {
        let owners = self.owners(&[class], name, after);
        let methods = self.kinds_of_methods(owners, name, resolver);
        let methods: BTreeSet<FuncId> = methods.into_iter().map(|(method, _)| method).collect();
        methods.into_iter().collect()
    }

    /// Those of the `owners` of `name`, each with [`Wrapper::Class`] if it is a class method there.
    /// One function may be a class method in one place and not in another.
    fn kinds_of_methods(
        &self,
        owners: BTreeSet<ClassId>,
        name: &str,
        resolver: &mut PyResolver<'_>,
    ) -> BTreeSet<(FuncId, Option<Wrapper>)> {
        let members = self.members(owners, name, true, resolver);
        let methods = members.iter().filter_map(|lead| match lead.target {
            Some(ResolvedEntity::Method(method)) => Some((method, None)),
            Some(ResolvedEntity::ClassMethod(method)) => Some((method, Some(Wrapper::Class))),
            _ => None,
        });
        methods.collect()
    }

    /// What a method gets for its first parameter. It may be taken from an object, or from the
    /// class itself (`through_class`), as `A.method(x)` does.
    fn self_arg(&self, method: FuncId, is_class_method: bool, through_class: bool) -> SelfArg {
        let names = self.member_names;
        // The class gives a method as it is. What a decorator makes of it is not known, so a
        // decorated one is taken to get the class.
        let is_as_written = !is_class_method && !names.decorated.contains(&method);
        if names.static_methods.contains(&method) || through_class && is_as_written {
            SelfArg::None
        } else {
            SelfArg::Bound
        }
    }

    /// The targets of a call of methods, each with what it gets for its first parameter.
    fn bound(
        &self,
        methods: impl IntoIterator<Item = (FuncId, Option<Wrapper>)>,
        through_class: bool,
    ) -> (Vec<FuncId>, SelfArgs) {
        let targets = methods.into_iter().map(|(method, wrapper)| {
            let is_class_method = wrapper == Some(Wrapper::Class);
            (
                method,
                self.self_arg(method, is_class_method, through_class),
            )
        });
        let targets: BTreeSet<(FuncId, SelfArg)> = targets.collect();
        let (targets, self_args): (Vec<FuncId>, Vec<SelfArg>) = targets.into_iter().unzip();
        (targets, self_args.into())
    }

    /// What a function that a class has under a name stands for. It may be written there as
    /// `wrapper(function)`, and `is_object` tells whether it is read from an object.
    fn found(&self, function: FuncId, wrapper: Option<Wrapper>, is_object: bool) -> ResolvedEntity {
        let is_class_method =
            wrapper == Some(Wrapper::Class) || self.member_names.class_methods.contains(&function);
        if is_class_method {
            ResolvedEntity::ClassMethod(function)
        } else if is_object && wrapper.is_none() {
            ResolvedEntity::Method(function)
        } else {
            ResolvedEntity::Func(function)
        }
    }

    /// The object that `lead` reads something from, by its possible classes, and what is read.
    fn object<'l>(&self, lead: &'l Lead) -> Option<(&BTreeSet<ClassId>, &'l str)> {
        let (_, name) = lead.text.split_once('.')?;
        let object = lead.object.filter(|_| !name.contains('.'))?;
        let classes = self.var_classes.get(&object);
        Some((classes.or_else(|| self.outer_classes.get(&object))?, name))
    }

    /// What `name` may stand for in `file`, also if that is a method or what a class body assigned.
    fn leads(&self, file: FileId, name: &DottedName, resolver: &mut PyResolver<'_>) -> Vec<Lead> {
        let mut leads: Vec<Lead> = Vec::new();
        for lead in resolver.leads(file, name) {
            // Whether a variable holds it, so the call does not show the object.
            let is_held = lead.text != name.text;
            for lead in self.read(lead, is_held, resolver) {
                if !leads.contains(&lead) {
                    leads.push(lead);
                }
            }
        }
        leads
    }

    /// What `lead` stands for if it reads something from a class or an object. That may always be
    /// something else as well, as any code can assign `object.name`, so `lead` itself stays. A
    /// method of an object that the call shows is left to the call.
    fn read(&self, lead: Lead, is_held: bool, resolver: &mut PyResolver<'_>) -> Vec<Lead> {
        let mut leads = Vec::new();
        if let Some(ResolvedEntity::ClassAttribute(class, name)) = &lead.target {
            if !self.is_method(*class, name) {
                let owners = self.owners(&[*class], name, 0);
                leads = self.members(owners, name, false, resolver);
            }
        } else if let Some((classes, name)) = self.object(&lead).filter(|_| lead.target.is_none()) {
            for class in classes {
                if self.is_method(*class, name) {
                    if is_held {
                        let owners = self.owners(&[*class], name, 0);
                        let methods = self.members(owners, name, true, resolver);
                        // They keep the variable, by which the method may be that of the class.
                        let object = lead.object;
                        leads.extend(methods.into_iter().map(|method| Lead { object, ..method }));
                    }
                } else if self.member_names.assigned.contains(name) {
                    let classes = &self.member_names.subclasses[class];
                    let owners = self.owners(classes, name, 0);
                    leads.append(&mut self.members(owners, name, true, resolver));
                }
            }
        }
        // The call has a note already, which covers the rest.
        leads.truncate(self.max_poly);
        leads.push(lead);
        leads
    }

    /// What the `owners` of `name` bind it to, read from a class or from an object (`is_object`).
    fn members(
        &self,
        owners: BTreeSet<ClassId>,
        name: &str,
        is_object: bool,
        resolver: &mut PyResolver<'_>,
    ) -> Vec<Lead> {
        let mut leads = Vec::new();
        for owner in owners {
            let owner = &self.classes[owner.0];
            if let Some(method) = owner.method(name) {
                // What is read from a class still stands for the method itself.
                if is_object {
                    let method = Some(self.found(method, None, is_object));
                    leads.push(Lead::new(name, Origin::Other(Other::Module), method));
                }
            }
            // The class may bind the name to something else, also beside a `def` of it.
            let values = owner.attributes.get(name).map(|value| &value.values);
            for value in values.into_iter().flatten() {
                for lead in resolver.leads(owner.file, value) {
                    let mut targets = match &lead.target {
                        Some(ResolvedEntity::Func(function)) => {
                            vec![self.found(*function, value.wrapper, is_object)]
                        }
                        Some(ResolvedEntity::ClassAttribute(class, name)) if self.steps > 0 => {
                            let steps = self.steps - 1;
                            let of_other = Objects { steps, ..*self };
                            let owners = of_other.owners(&[*class], name, 0);
                            let methods = of_other.kinds_of_methods(owners, name, resolver);
                            // What is read from a class is bound to it if it is a class method.
                            methods
                                .into_iter()
                                .map(|(function, wrapper)| {
                                    self.found(function, wrapper.or(value.wrapper), is_object)
                                })
                                .collect()
                        }
                        _ => Vec::new(),
                    };
                    // In the body of a class, a name may also be that of a method or a lambda.
                    let of_body = owner.methods.get(&value.text);
                    if lead.origin != Origin::Import
                        && let Some(&function) = of_body.or_else(|| owner.lambdas.get(&value.text))
                    {
                        targets.push(self.found(function, value.wrapper, is_object));
                    }
                    if targets.is_empty() {
                        leads.push(lead);
                        continue;
                    }
                    leads.extend(targets.into_iter().map(|target| Lead {
                        target: Some(target),
                        ..lead.clone()
                    }));
                }
            }
        }
        leads
    }

    /// Whether the nearest class that has the name, `class` or a base, has a `def` of it that can
    /// still be there at the end of its body.
    fn has_def(&self, class: ClassId, name: &str) -> bool {
        let orders = self.method_orders[&class].orders.iter();
        let mut nearest = orders.filter_map(|order| {
            let mut classes = order.iter().map(|class| &self.classes[class.0]);
            classes.find(|class| class.has(name))
        });
        nearest.any(|class| class.method(name).is_some())
    }

    /// Whether what an object of `class` has by that name is a method. A value of which nothing is
    /// known may well be the method of a base class, as in `show = wrap(Base.show)`.
    fn is_method(&self, class: ClassId, name: &str) -> bool {
        let owners = self.owners(&[class], name, 0).into_iter();
        let owners = owners.map(|owner| &self.classes[owner.0]);
        let mut known = owners.filter(|owner| !owner.is_unknown(name)).peekable();
        known.peek().is_some() && known.all(|owner| owner.method(name).is_some())
    }

    /// The classes that may give an object of one of `classes` the name: those on the way to the
    /// first that surely has it, by a method or an assignment.
    fn owners(&self, classes: &[ClassId], name: &str, after: usize) -> BTreeSet<ClassId> {
        let mut owners = BTreeSet::new();
        let members = self.member_names;
        if !members.assigned.contains(name) && !members.methods.contains(name) {
            return owners;
        }
        for order in classes.iter().flat_map(|c| &self.method_orders[c].orders) {
            for &id in order.iter().skip(after) {
                let class = &self.classes[id.0];
                if class.has(name) {
                    owners.insert(id);
                }
                if class.hides(name, members.is_written(name)) {
                    break;
                }
            }
        }
        owners
    }
}

struct CallResolveCtx<'a> {
    file: FileId,
    current_class: Option<ClassId>,
    /// The first parameter of a function in a class: the object, which may be one of a subclass,
    /// or the class in a class method. A static method has neither, but is read the same way.
    self_var: Option<SymbolId>,
    /// `self_var` in a class method or `__new__`, where it stands for the class, unless something
    /// else is assigned to it.
    class_var: Option<SymbolId>,
    nested_map: Option<&'a BTreeMap<String, FuncId>>,
    objects: Objects<'a>,
    guessed_vars: &'a FxHashSet<SymbolId>,
}

/// Builtin exception constructors, by their naming convention.
fn is_builtin_exception(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && (name.ends_with("Error") || name.ends_with("Exception") || name.ends_with("Warning"))
}

/// Finds what a call may run. It may run something else as well if the object may have another class,
/// or the variable that is called another value.
/// `inner` are the inner functions that the name may be bound to.
fn resolve_call(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    inner: Option<CallResolution>,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, SelfArgs) {
    let (callees, may_be_other) = leads_of(ctx, call, &call.callee_name, inner.is_some(), resolver);
    let (created, may_create_other) = leads_of(ctx, call, &call.receiver_dotted, false, resolver);
    let leads = callees.iter().flatten().filter_map(|lead| lead.object);
    let mut objects = call.receiver_var.into_iter().chain(leads);
    let is_guess = may_be_other
        || may_create_other
        || objects.any(|object| ctx.guessed_vars.contains(&object));
    let mut found = Vec::new();
    for callee in &callees {
        for created in &created {
            let (callee, created) = (callee.as_ref(), created.as_ref());
            match resolve_on_created(ctx, call, created, resolver) {
                Some(mut of_object) => found.append(&mut of_object),
                None => found.push(resolve_call_site(ctx, call, callee, created, resolver)),
            }
        }
    }
    found.extend(inner.map(|inner| (inner, SelfArg::None.into())));
    let (mut resolution, self_args) = if !is_guess && found.iter().all(|other| *other == found[0]) {
        found.swap_remove(0)
    } else {
        join_resolutions(is_guess, &found)
    };
    if let Some(targets) = resolution.targets_mut()
        && targets.len() > ctx.objects.max_poly
    {
        targets.truncate(ctx.objects.max_poly);
        let code = IncompleteCode::PolymorphicTargetBudgetExceeded;
        report(call, code, resolver);
    }
    (resolution, self_args)
}

/// What `name`, one of those of `call`, may stand for, and whether it may be something else, of which
/// nothing is known.
fn leads_of(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    name: &Option<Arc<DottedName>>,
    is_inner: bool,
    resolver: &mut PyResolver<'_>,
) -> (Vec<Option<Lead>>, bool) {
    let Some(name) = name else {
        return (vec![None], false);
    };
    let mut leads = ctx.objects.leads(ctx.file, name, resolver);
    let is_known_object =
        (call.receiver_var).is_some_and(|variable| ctx.objects.var_classes.contains_key(&variable));
    let is_unknown = |lead: &Lead| {
        let is_variable = lead.origin == Origin::Other(Other::Local);
        is_variable && (is_inner || lead.text == name.text)
    };
    let mut may_be_other = false;
    if is_inner {
        leads.retain(|lead| !is_unknown(lead));
    } else if !name.values.is_empty() && !is_known_object && !leads.iter().all(is_unknown) {
        may_be_other = leads.iter().any(is_unknown);
        leads.retain(|lead| !is_unknown(lead));
    }
    (leads.into_iter().map(Some).collect(), may_be_other)
}

/// Makes one of what a call does in different cases.
fn join_resolutions(
    is_guess: bool,
    found: &[(CallResolution, SelfArgs)],
) -> (CallResolution, SelfArgs) {
    let targets = found.iter().flat_map(|(resolution, self_args)| {
        let targets = resolution.targets().iter().enumerate();
        targets.map(move |(at, &target)| (target, self_args.of(at)))
    });
    let targets: BTreeSet<(FuncId, SelfArg)> = targets.collect();
    let (targets, self_args): (Vec<FuncId>, Vec<SelfArg>) = targets.into_iter().unzip();
    let is_project_code = |(resolution, _): &(CallResolution, SelfArgs)| {
        !resolution.targets().is_empty() && !matches!(resolution, CallResolution::Guessed { .. })
    };
    let resolution = if targets.is_empty() {
        CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct)
    } else if !is_guess && found.iter().all(is_project_code) {
        CallResolution::Resolved(targets)
    } else {
        CallResolution::Guessed {
            targets,
            certain: false,
        }
    };
    (resolution, self_args.into())
}

/// The call by what its names also were when the module loaded, if they were anything else.
fn older_call(call: &PyCallHint) -> Option<PyCallHint> {
    let older = |name: &Option<Arc<DottedName>>| name.as_ref()?.older.clone();
    let (callee, receiver) = (older(&call.callee_name), older(&call.receiver_dotted));
    (callee.is_some() || receiver.is_some()).then(|| PyCallHint {
        callee_name: callee.or_else(|| call.callee_name.clone()),
        receiver_dotted: receiver.or_else(|| call.receiver_dotted.clone()),
        ..call.clone()
    })
}

/// Adds to `now`, what a call runs by the names at the end, what else it may run: by an older
/// value of a name, or by a method of a subclass. `more` only adds. The targets of `now` stay and
/// come first, which the limit on targets so keeps, those of `more` follow, and a call that may run
/// something unknown still may.
fn add_targets(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    (now, now_args): (CallResolution, SelfArgs),
    (more, more_args): (CallResolution, SelfArgs),
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, SelfArgs) {
    let kept = now.targets().iter().enumerate();
    let kept = kept.map(|(at, &target)| (target, now_args.of(at)));
    let mut targets: Vec<(FuncId, SelfArg)> = kept.collect();
    let kept = targets.len();
    let new = more.targets().iter().enumerate();
    let new = new.map(|(at, &target)| (target, more_args.of(at)));
    // A function may be there twice, with something else as `self`.
    let new: Vec<_> = new.filter(|target| !targets.contains(target)).collect();
    if new.is_empty() {
        return (now, now_args);
    }
    targets.extend(new);
    if targets.len() > ctx.objects.max_poly {
        targets.truncate(ctx.objects.max_poly.max(kept));
        let code = IncompleteCode::PolymorphicTargetBudgetExceeded;
        report(call, code, resolver);
    }
    // It is surely project code only if both are.
    let (mut resolution, _) = join_resolutions(false, &[(now, now_args), (more, more_args)]);
    let (targets, self_args): (Vec<FuncId>, Vec<SelfArg>) = targets.into_iter().unzip();
    if let Some(all) = resolution.targets_mut() {
        *all = targets;
    }
    (resolution, self_args.into())
}

fn report(call: &PyCallHint, code: IncompleteCode, resolver: &mut PyResolver<'_>) {
    // A call that an entry of the vocab explains is no call that could not be resolved.
    let own = &resolver.modules.own;
    let explained = call.explained_by.as_deref();
    let is_explained = explained.is_some_and(|package| package.all_external(own, call.origin.file));
    if is_explained && code != IncompleteCode::PolymorphicTargetBudgetExceeded {
        return;
    }
    let site = IncompleteSiteKey::new(call.origin.file, call.origin.range, code, None);
    resolver.incomplete.insert(site);
}

/// The result for a call that is followed no further, which the report says.
fn lost_call(
    call: &PyCallHint,
    code: IncompleteCode,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, SelfArgs) {
    report(call, code, resolver);
    (CallResolution::Unresolved(code), SelfArg::None.into())
}

/// What `MyClass().method(...)` may run, if `created` is a class of the project.
fn resolve_on_created(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    created: Option<&Lead>,
    resolver: &mut PyResolver<'_>,
) -> Option<Vec<(CallResolution, SelfArgs)>> {
    let method = call.method_name.as_deref()?;
    let Some(ResolvedEntity::Class(class)) = created?.target else {
        return None;
    };
    if ctx.objects.is_method(class, method) {
        let owners = ctx.objects.owners(&[class], method, 0);
        let methods = ctx.objects.kinds_of_methods(owners, method, resolver);
        let (methods, self_args) = ctx.objects.bound(methods, false);
        return Some(vec![(CallResolution::Resolved(methods), self_args)]);
    }
    let owners = ctx.objects.owners(&[class], method, 0);
    let assigned = ctx.objects.members(owners, method, true, resolver);
    let targets = assigned.iter().filter_map(|lead| lead.target.as_ref());
    let targets = targets.take(ctx.objects.max_poly);
    let mut found: Vec<_> = targets
        .map(|target| entity_to_call_resolution(ctx, call, target, false, resolver))
        .collect();
    // It may always be something else as well.
    let dynamic = IncompleteCode::DynamicDispatchOrReflection;
    found.push(lost_call(call, dynamic, resolver));
    Some(found)
}

/// What a call runs if the name of the callee, and of what is called to get its object, stand for
/// one thing each.
fn resolve_call_site(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    callee: Option<&Lead>,
    created: Option<&Lead>,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, SelfArgs) {
    let dynamic = IncompleteCode::DynamicDispatchOrReflection;
    let unsupported = IncompleteCode::UnsupportedLanguageConstruct;
    let Some(lead) = callee.filter(|_| !call.is_dynamic) else {
        return lost_call(call, dynamic, resolver);
    };
    let name = lead.text.as_str();
    // Whether what is called is taken from the class: by `cls.name`, by a variable that holds
    // that, or by `super()` in a class method.
    let is_super = call.receiver_is_super || created.is_some_and(|created| created.text == "super");
    let through_class = ctx.class_var.is_some_and(|class| {
        let object = call.receiver_var.or(lead.object);
        let is_of_class = object == Some(class) && call.receiver_is_self_attr.is_none();
        is_super || is_of_class && name.split('.').count() <= 2
    });
    let is_local = lead.origin == Origin::Other(Other::Local);
    // Reflection builtins.
    if !is_local && matches!(name, "getattr" | "setattr" | "__import__") {
        return lost_call(call, dynamic, resolver);
    }

    // 1. Direct call with no receiver (e.g., `helper(x)`, `alias_fn(x)`).
    if call.receiver_var.is_none()
        && !call.receiver_is_super
        && created.is_none()
        && call.method_name.is_none()
    {
        if is_local {
            let nested = ctx.nested_map.and_then(|nested| nested.get(name));
            let resolution = match nested {
                Some(&function) => CallResolution::Resolved(vec![function]),
                None => CallResolution::Unresolved(unsupported),
            };
            return (resolution, SelfArg::None.into());
        }
        if let Some(entity) = &lead.target {
            return entity_to_call_resolution(ctx, call, entity, through_class, resolver);
        }
        let is_builtin = vocab::python().function(name).is_some();
        return match lead.origin {
            // ADR 0002: explicitly imported symbol that failed to resolve emits PrecisionTierGap
            // (skip known Python builtins and unimported external helpers).
            Origin::Import if !is_builtin && !name.contains('.') => {
                lost_call(call, unsupported, resolver)
            }
            // A builtin's behaviour is known: it resolves to no project code, not to a lost call.
            Origin::Other(_) if is_builtin || is_builtin_exception(name) => {
                (CallResolution::Resolved(Vec::new()), SelfArg::None.into())
            }
            _ => (
                CallResolution::Unresolved(unsupported),
                SelfArg::None.into(),
            ),
        };
    }

    // 2. `super().method(...)` -> next class in C3 MRO after current class.
    if is_super
        && let Some(method) = call.method_name.as_deref()
        && let Some(class) = ctx.current_class
    {
        let owners = ctx.objects.owners(&[class], method, 1);
        let methods = ctx.objects.kinds_of_methods(owners, method, resolver);
        if !methods.is_empty() {
            let (methods, self_args) = ctx.objects.bound(methods, through_class);
            return (CallResolution::Resolved(methods), self_args);
        }
    }

    // 3. Module/class call `pkg.mod.func(...)` / `MyClass.method(...)`.
    if let Some(entity) = &lead.target {
        return entity_to_call_resolution(ctx, call, entity, through_class, resolver);
    }

    // 4. Method call on a locally known receiver variable (`obj.method(...)`, `self.method(...)`).
    // Ignore `self.attr.method(...)` unless attr class is known — fall through to Unresolved.
    if let (Some(variable), Some(method)) = (call.receiver_var, call.method_name.as_deref())
        && call.receiver_is_self_attr.is_none()
        && let Some(classes) = ctx.objects.var_classes.get(&variable)
    {
        // What a class assigns is a lead of its own, as it may be something else as well.
        let classes = classes
            .iter()
            .filter(|&&class| ctx.objects.is_method(class, method));
        let methods = classes.flat_map(|&class| {
            let owners = ctx.objects.owners(&[class], method, 0);
            ctx.objects.kinds_of_methods(owners, method, resolver)
        });
        let (targets, self_args) = ctx.objects.bound(methods, through_class);
        if targets.len() == 1 {
            return (CallResolution::Resolved(targets), self_args);
        }
        if targets.len() > 1 {
            return (CallResolution::PolymorphicMayTaint(targets), self_args);
        }
    }

    // 5. Unknown-class receiver: NO repo-wide name-only method spraying!
    // Emit Precision-tier gap for direct unknown-class variable receivers (`obj.m()`)
    // and any chained receiver whose method name exists on a project class.
    let is_direct_unknown_receiver = call.receiver_is_self_attr.is_none();
    let matches_project_method = call
        .method_name
        .as_deref()
        .is_some_and(|m| ctx.objects.member_names.methods.contains(m));
    if is_direct_unknown_receiver || matches_project_method {
        report(call, dynamic, resolver);
    }
    (CallResolution::Unresolved(dynamic), SelfArg::None.into())
}

/// What `self.method(...)` may also run, as `self` may be an object of a subclass: the methods of
/// the subclasses, for [`add_targets`].
fn overrides(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    resolver: &mut PyResolver<'_>,
) -> Option<(CallResolution, SelfArgs)> {
    let (variable, method) = (call.receiver_var?, call.method_name.as_deref()?);
    // Python renames a private name for each class, so a subclass does not override it.
    let is_private = method.starts_with("__") && !method.ends_with("__");
    if ctx.self_var != Some(variable) || call.receiver_is_self_attr.is_some() || is_private {
        return None;
    }
    let class = ctx.current_class?;
    let subclasses = ctx.objects.member_names.subclasses.get(&class)?;
    let owners = ctx.objects.owners(subclasses, method, 0);
    let classes = ctx.objects.classes;
    if owners
        .iter()
        .any(|owner| classes[owner.0].is_unknown(method))
    {
        let dynamic = IncompleteCode::DynamicDispatchOrReflection;
        report(call, dynamic, resolver);
    }
    let theirs: BTreeSet<(FuncId, Option<Wrapper>)> = if ctx.objects.is_method(class, method) {
        ctx.objects.kinds_of_methods(owners, method, resolver)
    } else {
        // The class may be an abstract one. What subclasses assign is followed already, as what
        // the name leads to: adding it here too would reach the limit where there are many.
        let defs = owners
            .iter()
            .filter_map(|owner| classes[owner.0].method(method));
        defs.map(|def| (def, None)).collect()
    };
    // `self` is the class where `class_var` is.
    let (theirs, self_args) = ctx.objects.bound(theirs, ctx.class_var.is_some());
    Some((CallResolution::Resolved(theirs), self_args))
}

fn entity_to_call_resolution(
    ctx: &CallResolveCtx<'_>,
    call: &PyCallHint,
    entity: &ResolvedEntity,
    through_class: bool,
    resolver: &mut PyResolver<'_>,
) -> (CallResolution, SelfArgs) {
    match entity {
        ResolvedEntity::Func(fid) | ResolvedEntity::Lambda(fid, true) => {
            (CallResolution::Resolved(vec![*fid]), SelfArg::None.into())
        }
        ResolvedEntity::Lambda(fid, false) => {
            let targets = vec![*fid];
            let certain = false;
            (
                CallResolution::Guessed { targets, certain },
                SelfArg::None.into(),
            )
        }
        ResolvedEntity::Method(function) | ResolvedEntity::ClassMethod(function) => {
            let is_class_method = matches!(entity, ResolvedEntity::ClassMethod(_));
            let objects = &ctx.objects;
            let self_arg = match objects.self_arg(*function, is_class_method, through_class) {
                SelfArg::Bound if call.method_name.is_none() => SelfArg::Held,
                other => other,
            };
            (CallResolution::Resolved(vec![*function]), self_arg.into())
        }
        ResolvedEntity::Class(class) => {
            let constructors = ctx.objects.methods(*class, "__init__", 0, resolver);
            if constructors.is_empty() && !ctx.objects.owners(&[*class], "__init__", 0).is_empty() {
                return lost_call(call, IncompleteCode::DynamicDispatchOrReflection, resolver);
            }
            let self_arg = match constructors[..] {
                [] => SelfArg::None,
                _ => SelfArg::Created,
            };
            (CallResolution::Resolved(constructors), self_arg.into())
        }
        // A direct class attribute call does NOT bind `self`, but a class method gets the class.
        ResolvedEntity::ClassAttribute(class, name) => {
            let owners = ctx.objects.owners(&[*class], name, 0);
            let methods = ctx.objects.kinds_of_methods(owners, name, resolver);
            if methods.is_empty() {
                return lost_call(call, IncompleteCode::DynamicDispatchOrReflection, resolver);
            }
            // What is written as `Name.method = function` is not followed. Where something writes
            // the name, and a lambda or `classmethod(f)` may be what runs, the call may run
            // something else. Where the class that has the name has a `def` of it, that is taken at
            // its word.
            let is_value = |&(method, wrapper): &(FuncId, Option<Wrapper>)| {
                let names = ctx.objects.member_names;
                let is_decorated = names.class_methods.contains(&method);
                names.lambdas.contains(&method) || wrapper.is_some() && !is_decorated
            };
            let is_written = ctx.objects.member_names.is_written(name);
            let may_be_other =
                is_written && methods.iter().any(is_value) && !ctx.objects.has_def(*class, name);
            let with_self_arg = |(method, wrapper)| match wrapper {
                Some(Wrapper::Class) => (method, SelfArg::Held),
                _ => (method, SelfArg::None),
            };
            let (methods, self_args): (Vec<FuncId>, Vec<SelfArg>) =
                methods.into_iter().map(with_self_arg).unzip();
            let resolution = if may_be_other {
                report(call, IncompleteCode::DynamicDispatchOrReflection, resolver);
                CallResolution::Guessed {
                    targets: methods,
                    certain: false,
                }
            } else {
                CallResolution::Resolved(methods)
            };
            (resolution, self_args.into())
        }
        ResolvedEntity::ModuleGetAttr
        | ResolvedEntity::DynamicReflection
        | ResolvedEntity::Module => {
            lost_call(call, IncompleteCode::DynamicDispatchOrReflection, resolver)
        }
    }
}

/// The orders in which Python may look through the classes of an object for a method, each with
/// the object's own class first. There are several if a base class comes from different modules.
#[derive(Clone, Debug)]
struct MethodOrders {
    orders: Vec<Vec<ClassId>>,
    /// False if the classes do not fit together, or if there are too many orders.
    is_complete: bool,
}

const MAX_METHOD_ORDERS: usize = 16;

/// Puts the method orders of `class` and of the classes above it into `memo`, a class after the
/// classes above it. The way up is kept in a list and not on the stack of the thread, since a
/// chain of base classes can be as long as the project.
fn find_method_orders(
    class: ClassId,
    classes: &[GlobalClassInfo],
    memo: &mut FxHashMap<ClassId, MethodOrders>,
) {
    if memo.contains_key(&class) {
        return;
    }
    let mut way = vec![class];
    let mut on_way = FxHashSet::from_iter([class]);
    while let Some(&class) = way.last() {
        let mut bases = classes[class.0].resolved_bases.iter().flatten().copied();
        match bases.find(|base| !memo.contains_key(base) && !on_way.contains(base)) {
            Some(base) => {
                on_way.insert(base);
                way.push(base);
            }
            None => {
                let found = method_orders_of(class, classes, memo);
                memo.insert(class, found);
                on_way.remove(&class);
                way.pop();
            }
        }
    }
}

/// The method orders of a class from those of its base classes. A base class without them is one
/// that `class` is itself above.
fn method_orders_of(
    class: ClassId,
    classes: &[GlobalClassInfo],
    memo: &FxHashMap<ClassId, MethodOrders>,
) -> MethodOrders {
    let mut is_complete = true;
    // For each choice of base classes, the order of each.
    let mut choices: Vec<Vec<Vec<ClassId>>> = vec![Vec::new()];
    for base in &classes[class.0].resolved_bases {
        let mut of_base = Vec::new();
        for &class in base {
            match memo.get(&class) {
                Some(found) => {
                    is_complete &= found.is_complete;
                    of_base.extend(found.orders.iter().cloned());
                }
                None => {
                    is_complete = false;
                    of_base.push(vec![class]);
                }
            }
        }
        let (count, all) = (choices.len(), choices.len() * of_base.len());
        // If there are too many, each order at least once.
        let pairs: Vec<(usize, usize)> = if all <= MAX_METHOD_ORDERS {
            (0..all).map(|at| (at % count, at / count)).collect()
        } else {
            is_complete = false;
            let longer = count.max(of_base.len()).min(MAX_METHOD_ORDERS);
            (0..longer)
                .map(|at| (at % count, at % of_base.len()))
                .collect()
        };
        let longer = pairs.into_iter().map(|(choice, order)| {
            let mut longer = choices[choice].clone();
            longer.push(of_base[order].clone());
            longer
        });
        choices = longer.collect();
    }
    let mut orders = Vec::new();
    for bases in choices {
        match merge_c3(bases) {
            Some(order) if !order.contains(&class) => orders.push([&[class], &*order].concat()),
            _ => is_complete = false,
        }
    }
    if orders.is_empty() {
        orders.push(vec![class]);
    }
    MethodOrders {
        orders,
        is_complete,
    }
}

/// The order of the classes behind some base classes, each given with its own order.
fn merge_c3(mut bases: Vec<Vec<ClassId>>) -> Option<Vec<ClassId>> {
    // The order of one base class is the answer as it is. Merging it takes its length squared,
    // for each class of a long chain.
    if bases.len() == 1 {
        return bases.pop();
    }
    let direct = bases.iter().map(|order| order[0]).collect();
    let mut orders = bases;
    orders.push(direct);
    let mut merged = Vec::new();
    loop {
        orders.retain(|order| !order.is_empty());
        if orders.is_empty() {
            return Some(merged);
        }
        let is_later = |class| orders.iter().any(|order| order[1..].contains(&class));
        let mut firsts = orders.iter().map(|order| order[0]);
        let next = firsts.find(|&class| !is_later(class))?;
        merged.push(next);
        for order in &mut orders {
            if order[0] == next {
                order.remove(0);
            }
        }
    }
}

struct ParallelCallResolutionOut {
    sites: Vec<(CallSiteKey, CallSiteMeta)>,
    incomplete: FxHashSet<IncompleteSiteKey>,
    missing_modules: FxHashSet<String>,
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

    /// The method orders of the last class. Each class comes with what each of its bases may be.
    fn orders_of_last(bases: &[&[&[usize]]]) -> MethodOrders {
        let class = |bases: &&[&[usize]]| GlobalClassInfo {
            file: FileId(0),
            raw_bases: vec![],
            resolved_bases: bases
                .iter()
                .map(|base| base.iter().copied().map(ClassId).collect())
                .collect(),
            methods: BTreeMap::new(),
            lambdas: BTreeMap::new(),
            attributes: Arc::default(),
            origin: OriginSpan::direct(FileId(0), ByteSpan::new(0, 1)),
        };
        let classes: Vec<_> = bases.iter().map(class).collect();
        let last = ClassId(classes.len() - 1);
        let mut memo = FxHashMap::default();
        find_method_orders(last, &classes, &mut memo);
        memo.remove(&last).unwrap()
    }

    #[test]
    fn a_very_long_chain_of_base_classes_is_ordered_without_recursion() {
        const CLASSES: usize = 2_000;
        // Far less stack than a walk would need that called itself for each class.
        const STACK: usize = 64 << 10;
        let above: Vec<[usize; 1]> = (0..CLASSES - 1).map(|class| [class]).collect();
        let bases: Vec<[&[usize]; 1]> = above.iter().map(|base| [&base[..]]).collect();
        let mut classes: Vec<&[&[usize]]> = vec![&[]];
        classes.extend(bases.iter().map(|base| &base[..]));
        let found = std::thread::scope(|scope| {
            let thread = std::thread::Builder::new().stack_size(STACK);
            let walk = thread.spawn_scoped(scope, || orders_of_last(&classes));
            walk.unwrap().join().unwrap()
        });
        let up: Vec<_> = (0..CLASSES).rev().map(ClassId).collect();
        assert_eq!(found.orders, [up]);
        assert!(found.is_complete);
    }

    #[test]
    fn c3_mro_linearizes_diamond_inheritance() {
        // D(B, C), B(A), C(A), A() -> [D, B, C, A]
        let found = orders_of_last(&[&[], &[&[0]], &[&[0]], &[&[1], &[2]]]);
        assert_eq!(found.orders, [[3, 1, 2, 0].map(ClassId)]);
        assert!(found.is_complete);
    }

    #[test]
    fn a_base_class_from_two_modules_gives_two_method_orders() {
        let found = orders_of_last(&[&[], &[], &[&[0, 1]], &[&[2]]]);
        assert_eq!(found.orders, [[3, 2, 0], [3, 2, 1]].map(|o| o.map(ClassId)));
        assert!(found.is_complete);
    }

    #[test]
    fn classes_that_do_not_fit_together_are_told() {
        // A class that is its own base, and `C(A, B)` with `B(A)`.
        for bases in [&[&[&[0][..]][..]][..], &[&[], &[&[0]], &[&[0], &[1]]]] {
            let found = orders_of_last(bases);
            assert_eq!(found.orders, [[ClassId(bases.len() - 1)]]);
            assert!(!found.is_complete);
        }
    }
}
