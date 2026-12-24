//! Standalone C++ `ProgramIndex` / `LanguageIndexAdapter` implementing:
//! - Zero-offset `CppFileExportSummary: Eq` (ADR 0005 Early Cutoff #1)
//! - Declared-type & arity overload resolution in lexical, namespace, and `using` scope
//!   (stripping cv-qualifiers/`&`/`const`; NO implicit conversions or ADL per ADR 0002;
//!   unioning remaining ties as `PolymorphicMayTaint` + **Precision-tier gap**)
//! - Bounded project Class Hierarchy Analysis (CHA) for virtual method calls
//!   (honoring `max_polymorphic_targets`)
//! - Generic template summaries (ignoring template type args during call matching)
//! - Constructor & destructor resolution with `receiver_binds_self: true`
//! - Internal linkage isolation (`static` and anonymous `namespace { ... }`). The text of a header
//!   is part of the including file: when an `#include` was not found, a call that nothing else
//!   resolves reaches the internal functions of the scanned files the include may mean.

use crate::c_index::{is_known_c_stdlib_fn, names_given_to_others, unknown_callee_resolution};
use crate::cpp_cfg::{
    CppCallKind, CppFileCfgs, CppProjectTypes, as_namespace_def, extract_class_name,
    extract_declarator_ident, find_class_body, find_func_def_header, is_cpp_name_node,
    is_template_decl, lower_cpp_file_with_types, normalize_cpp_type, short_cpp_name, strip_ptr,
    strip_template_args,
};
use crate::header_lookup::{Fitting, HeaderLookup, IncludeFacts, LookupFile, UnresolvedInclude};
use crate::nesting::{InnerCall, inner_call_sites, inner_calls};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, CallGraph, CallResolution, CallSiteKey,
    CallSiteMeta, CallTarget, CallableId, ContainerKind, FileCfgs, FileId, FuncId, FuncMeta,
    IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey, NormalizedAst, OriginSpan,
    PathExistenceProbe, ProgramModel,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Zero-offset semantic export summary for a C++ translation unit (ADR 0005 Early Cutoff #1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CppFileExportSummary {
    pub rel_path: String,
    /// Sorted external functions/methods: `(qualified_or_name, param_types, is_template)`.
    pub external_funcs: Vec<(String, Vec<String>, bool)>,
    /// Sorted internal (`static` / anon-namespace) functions.
    pub internal_funcs: Vec<(String, Vec<String>)>,
    /// Sorted classes with base lists and virtual method names.
    pub classes: Vec<(String, Vec<String>, Vec<String>)>,
}

/// Extracted class hierarchy metadata used by bounded project CHA.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CppClassSummary {
    pub qualified_name: String,
    pub short_name: String,
    pub namespace: String,
    pub bases: Vec<String>,
    pub virtual_methods: BTreeSet<String>,
    /// Names of the fields and methods the class itself declares, and whether the class has their
    /// body, sorted. `None` if this is only a declaration of the class.
    pub members: Option<Vec<(String, bool)>>,
    pub has_destructor: bool,
}

/// Lightweight per-call hint extracted from a C++ `FunctionCfg`.
#[derive(Clone, Debug)]
pub struct CppCallHint {
    pub instr: IlNodeId,
    pub callee_name: Option<String>,
    pub is_ctor: bool,
    pub is_dtor: bool,
    pub is_method: bool,
    pub arg_types: Vec<Option<String>>,
    pub arg_count: usize,
    pub receiver_type: Option<String>,
    pub origin: OriginSpan,
}

/// Lightweight per-callable summary extracted from a C++ translation unit.
#[derive(Clone, Debug)]
pub struct CppFuncSummary {
    pub callable: CallableId,
    pub namespace: String,
    pub in_anon_namespace: bool,
    pub class_name: Option<String>,
    pub short_name: Option<String>,
    pub full_name: Option<String>,
    /// Explicit parameter count (EXCLUDING implicit `this` for methods/ctors/dtors).
    pub explicit_param_count: usize,
    /// Total parameter count (INCLUDING implicit `this` for methods/ctors/dtors).
    pub total_param_count: usize,
    pub param_names: Vec<String>,
    pub param_types: Vec<String>,
    pub is_method: bool,
    pub is_ctor: bool,
    pub is_dtor: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub is_template: bool,
    pub is_internal: bool,
    /// The function is only there under a condition nobody told us.
    pub is_conditional: bool,
    pub using_namespaces: Vec<String>,
    pub using_decls: Vec<String>,
    pub origin: OriginSpan,
    pub calls: Vec<CppCallHint>,
    pub inner_calls: Vec<InnerCall>,
}

/// Lightweight per-file C++ export & call-hint summary.
#[derive(Clone, Debug)]
pub struct CppFileIndexSummary {
    pub file_id: FileId,
    pub rel_path: String,
    pub classes: Vec<CppClassSummary>,
    pub funcs: Vec<CppFuncSummary>,
    /// The `#include`s that were not found.
    pub unresolved_includes: Vec<UnresolvedInclude>,
    /// Sorted names that the file gives to something other than an internal function with a body
    /// in it.
    pub other_names: Vec<String>,
    /// Call instruction sites already matched locally by a rule source/sink/sanitizer.
    pub matched_indirect_sites: FxHashSet<(CallableId, IlNodeId)>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

impl CppFileIndexSummary {
    /// Extracts the zero-offset [`CppFileExportSummary`] for ADR 0005 Early Cutoff #1.
    pub fn export_summary(&self) -> CppFileExportSummary {
        let mut external_funcs = Vec::new();
        let mut internal_funcs = Vec::new();
        for f in &self.funcs {
            let Some(ref nm) = f.full_name else { continue };
            if f.is_internal {
                internal_funcs.push((nm.clone(), f.param_types.clone()));
            } else {
                external_funcs.push((nm.clone(), f.param_types.clone(), f.is_template));
            }
        }
        external_funcs.sort();
        internal_funcs.sort();

        let mut classes: Vec<(String, Vec<String>, Vec<String>)> = self
            .classes
            .iter()
            .map(|c| {
                let mut bases = c.bases.clone();
                bases.sort();
                let vms: Vec<String> = c.virtual_methods.iter().cloned().collect();
                (c.qualified_name.clone(), bases, vms)
            })
            .collect();
        classes.sort();

        CppFileExportSummary {
            rel_path: self.rel_path.clone(),
            external_funcs,
            internal_funcs,
            classes,
        }
    }

    /// Remaps embedded header [`FileId`]s in `OriginSpan`s and incomplete diagnostics
    /// to canonical project-wide [`FileId`]s.
    pub fn remap_files(&mut self, map_file: impl Fn(FileId) -> FileId) {
        for f in &mut self.funcs {
            f.origin.file = map_file(f.origin.file);
            for c in &mut f.calls {
                c.origin.file = map_file(c.origin.file);
            }
            for c in &mut f.inner_calls {
                c.origin.file = map_file(c.origin.file);
            }
        }
        for site in &mut self.incomplete {
            site.file = map_file(site.file);
        }
    }
}

/// Lowers a C++ `NormalizedAst` with project-wide known types and extracts both [`FileCfgs`]
/// and [`CppFileIndexSummary`] in a single pass.
pub fn lower_cpp_file_and_extract_summary(
    file_id: FileId,
    rel_path: &str,
    ast: &NormalizedAst,
    project_types: &CppProjectTypes,
    includes: &IncludeFacts,
) -> (FileCfgs, CppFileIndexSummary) {
    let lowered = lower_cpp_file_with_types(ast, file_id, project_types);
    let summary = extract_summary_from_lowered(file_id, rel_path, ast, &lowered, includes);
    (lowered.file_cfgs, summary)
}

fn extract_summary_from_lowered(
    file_id: FileId,
    rel_path: &str,
    ast: &NormalizedAst,
    lowered: &CppFileCfgs,
    includes: &IncludeFacts,
) -> CppFileIndexSummary {
    let mut classes = Vec::new();
    let mut ns_stack = Vec::new();
    collect_class_summaries(ast, ast.root, &mut ns_stack, &mut classes);

    let mut funcs = Vec::with_capacity(lowered.file_cfgs.cfgs.len());
    for (cfg, meta) in lowered
        .file_cfgs
        .cfgs
        .iter()
        .zip(lowered.callable_metas.iter())
    {
        let param_names: Vec<String> = cfg
            .params
            .iter()
            .map(|sym| {
                lowered
                    .file_cfgs
                    .symbols
                    .symbols
                    .get(sym.0 as usize)
                    .map(|s| s.name.clone())
                    .unwrap_or_default()
            })
            .collect();
        let is_internal = meta.is_static || meta.in_anon_namespace;
        let mut calls = Vec::new();
        for bb in &cfg.blocks {
            for instr in &bb.instrs {
                let IlInstrKind::Call(call) = &instr.kind else {
                    continue;
                };
                if cfg.nesting.runs.contains_key(&instr.id) {
                    continue;
                }
                let callee_name = match &call.callee {
                    CallTarget::Direct { name, .. } => Some(name.clone()),
                    CallTarget::Dynamic(_) => None,
                    CallTarget::Inner { .. } => continue,
                };
                let kind = meta
                    .call_kind
                    .get(&instr.id)
                    .copied()
                    .unwrap_or(CppCallKind::FreeOrQualified);
                let is_ctor = kind == CppCallKind::Ctor;
                let is_dtor = kind == CppCallKind::Dtor;
                let is_method = matches!(kind, CppCallKind::Method { .. });
                let arg_types = meta
                    .call_arg_types
                    .get(&instr.id)
                    .cloned()
                    .unwrap_or_else(|| vec![None; call.args.len()]);
                let receiver_type = meta.call_receiver_types.get(&instr.id).cloned();

                calls.push(CppCallHint {
                    instr: instr.id,
                    callee_name,
                    is_ctor,
                    is_dtor,
                    is_method,
                    arg_types,
                    arg_count: call.args.len(),
                    receiver_type,
                    origin: instr.origin,
                });
            }
        }

        funcs.push(CppFuncSummary {
            callable: cfg.callable,
            namespace: meta.namespace.clone(),
            in_anon_namespace: meta.in_anon_namespace,
            class_name: meta.class_name.clone(),
            short_name: meta.short_name.clone(),
            full_name: cfg.name.clone(),
            explicit_param_count: meta.param_types.len(),
            total_param_count: cfg.params.len(),
            param_names,
            param_types: meta.param_types.clone(),
            is_method: meta.is_method,
            is_ctor: meta.is_ctor,
            is_dtor: meta.is_dtor,
            is_virtual: meta.is_virtual,
            is_override: meta.is_override,
            is_template: meta.is_template,
            is_internal,
            is_conditional: cfg
                .origin_ast
                .is_some_and(|fn_ast| includes.is_conditional(ast.node(fn_ast).span)),
            using_namespaces: meta.using_namespaces.clone(),
            using_decls: meta.using_decls.clone(),
            origin: cfg.origin,
            calls,
            inner_calls: inner_calls(cfg, ast),
        });
    }

    CppFileIndexSummary {
        file_id,
        rel_path: rel_path.to_string(),
        classes,
        funcs,
        unresolved_includes: includes.unresolved.clone(),
        other_names: names_given_to_others(ast, includes),
        matched_indirect_sites: FxHashSet::default(),
        incomplete: lowered.file_cfgs.incomplete.clone(),
    }
}

/// What the class with this `body` declares itself, see [`CppClassSummary::members`].
fn class_members(ast: &NormalizedAst, body: AstNodeId) -> Vec<(String, bool)> {
    let mut members = Vec::new();
    let mut pending = ast.child_ids(body).to_vec();
    while let Some(member) = pending.pop() {
        let kids = ast.child_ids(member);
        if ast.node(member).kind == AstNodeKind::FunctionDef {
            if let Some((Some(name), _, _)) = find_func_def_header(ast, member) {
                members.push((name, true));
            }
        } else if is_template_decl(ast, member) {
            pending.extend(kids);
        } else {
            let declarators = kids
                .iter()
                .filter(|&&kid| ast.node(kid).kind != AstNodeKind::Operator)
                .skip(1);
            for &declarator in declarators {
                let target = match ast.node(declarator).kind {
                    AstNodeKind::Assign => ast.child_ids(declarator)[0],
                    _ => declarator,
                };
                if let Some(name) = extract_declarator_ident(ast, target, false) {
                    members.push((ast.node_text(name).trim().to_string(), false));
                }
            }
        }
    }
    // A member with a body comes first, and stays.
    members.sort_unstable_by(|a, b| (&a.0, b.1).cmp(&(&b.0, a.1)));
    members.dedup_by(|a, b| a.0 == b.0);
    members.shrink_to_fit();
    members
}

fn collect_class_summaries(
    ast: &NormalizedAst,
    node_id: AstNodeId,
    ns_stack: &mut Vec<String>,
    out: &mut Vec<CppClassSummary>,
) {
    let node = ast.node(node_id);
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::Other)
        && let Some((ns_name, body_id)) = as_namespace_def(ast, node_id)
    {
        let pushed = if let Some(n) = ns_name {
            ns_stack.push(n);
            true
        } else {
            false
        };
        collect_class_summaries(ast, body_id, ns_stack, out);
        if pushed {
            ns_stack.pop();
        }
        return;
    }

    if node.kind == AstNodeKind::ClassDef {
        if let Some(short) = extract_class_name(ast, node_id) {
            let namespace = ns_stack.join("::");
            let qualified_name = if namespace.is_empty() {
                short.clone()
            } else {
                format!("{namespace}::{short}")
            };

            let mut bases = Vec::new();
            for &kid in ast.child_ids(node_id) {
                if ast.node(kid).kind == AstNodeKind::Container
                    && ast.node(kid).detail == AstNodeDetail::Container(ContainerKind::Other)
                    && ast.node_text(kid).trim_start().starts_with(':')
                {
                    for &bk in ast.child_ids(kid) {
                        if is_cpp_name_node(ast, bk) {
                            let bname = strip_template_args(ast.node_text(bk).trim()).to_string();
                            if !bname.is_empty() {
                                let full_base = if !namespace.is_empty() && !bname.contains("::") {
                                    format!("{namespace}::{bname}")
                                } else {
                                    bname
                                };
                                bases.push(full_base);
                            }
                        }
                    }
                }
            }

            let mut virtual_methods = BTreeSet::new();
            let mut has_destructor = false;
            if let Some(body) = find_class_body(ast, node_id) {
                for &member in ast.child_ids(body) {
                    let mk = ast.node(member).kind;
                    if mk == AstNodeKind::FunctionDef {
                        let is_v = ast.child_ids(member).iter().any(|&c| {
                            ast.node(c).kind == AstNodeKind::Operator
                                && matches!(
                                    ast.node_text(c).trim(),
                                    "virtual" | "override" | "final"
                                )
                        });
                        if let Some((Some(nm), _, is_ovr)) = find_func_def_header(ast, member) {
                            let sn = strip_template_args(short_cpp_name(&nm));
                            if sn.starts_with('~') {
                                has_destructor = true;
                            }
                            if is_v || is_ovr {
                                virtual_methods.insert(sn.to_string());
                            }
                        }
                    } else if mk == AstNodeKind::Container
                        && ast.node(member).detail
                            == AstNodeDetail::Container(ContainerKind::StructField)
                    {
                        let is_v = ast.child_ids(member).iter().any(|&c| {
                            ast.node(c).kind == AstNodeKind::Operator
                                && matches!(
                                    ast.node_text(c).trim(),
                                    "virtual" | "override" | "final"
                                )
                        });
                        let text = ast.node_text(member);
                        if text.contains('~') {
                            has_destructor = true;
                        }
                        if is_v && let Some((Some(nm), _, _)) = find_func_def_header(ast, member) {
                            virtual_methods
                                .insert(strip_template_args(short_cpp_name(&nm)).to_string());
                        }
                        // Also check `override` / `final` inside `DeclFn`.
                        for &c in ast.child_ids(member) {
                            if ast.node(c).kind == AstNodeKind::Container
                                && ast.node(c).detail
                                    == AstNodeDetail::Container(ContainerKind::DeclFn)
                                && let Some(ident) = extract_declarator_ident(ast, c, false)
                            {
                                let has_ovr = ast.child_ids(c).iter().any(|&ck| {
                                    ast.node(ck).kind == AstNodeKind::Operator
                                        && matches!(ast.node_text(ck).trim(), "override" | "final")
                                });
                                if has_ovr {
                                    virtual_methods.insert(
                                        strip_template_args(short_cpp_name(ast.node_text(ident)))
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    } else if mk == AstNodeKind::ClassDef
                        || (mk == AstNodeKind::Container && is_template_decl(ast, member))
                    {
                        collect_class_summaries(ast, member, ns_stack, out);
                    }
                }
            }

            out.push(CppClassSummary {
                qualified_name,
                short_name: short,
                namespace,
                bases,
                virtual_methods,
                members: find_class_body(ast, node_id).map(|body| class_members(ast, body)),
                has_destructor,
            });
        }
        return;
    }

    for &kid in ast.child_ids(node_id) {
        collect_class_summaries(ast, kid, ns_stack, out);
    }
}

/// Configuration options controlling C++ project indexing and build-metadata diagnostics.
#[derive(Clone, Debug)]
pub struct CppIndexConfig {
    /// Maximum targets retained on a `PolymorphicMayTaint` call site (default `32`).
    pub max_polymorphic_targets: u32,
    /// True when `compile_commands.json` / `compile_flags.txt` or CLI `-I`/`-D` were supplied.
    pub has_build_metadata_or_overrides: bool,
    /// When true and `!has_build_metadata_or_overrides`, probe default metadata filenames via
    /// [`PathExistenceProbe`] to populate `probed_missing_paths`.
    pub probe_build_metadata: bool,
    /// Pre-recorded missing metadata paths (e.g. from `load_c_build_metadata`).
    pub probed_missing_paths: BTreeSet<String>,
}

impl Default for CppIndexConfig {
    fn default() -> Self {
        Self {
            max_polymorphic_targets: 32,
            has_build_metadata_or_overrides: false,
            probe_build_metadata: true,
            probed_missing_paths: BTreeSet::new(),
        }
    }
}

/// Builds an immutable cross-file C++ [`ProgramModel`] with declared-type/arity overload
/// resolution, bounded project CHA virtual dispatch, generic template summaries,
/// constructor/destructor binding, and internal linkage isolation.
pub fn build_cpp_program_model_from_summaries(
    summaries: &[CppFileIndexSummary],
    config: &CppIndexConfig,
    probe: &mut dyn PathExistenceProbe,
) -> ProgramModel {
    let mut sorted: Vec<&CppFileIndexSummary> = summaries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut probed_missing_paths = config.probed_missing_paths.clone();
    let mut incomplete_set: BTreeSet<IncompleteSiteKey> = BTreeSet::new();

    let mut has_metadata = config.has_build_metadata_or_overrides;
    if !has_metadata && config.probe_build_metadata {
        for cand in [
            "compile_commands.json",
            "build/compile_commands.json",
            "compile_flags.txt",
        ] {
            if probe.exists(cand) {
                has_metadata = true;
                break;
            }
            probed_missing_paths.insert(cand.to_string());
        }
    }
    if !has_metadata && let Some(first) = sorted.first() {
        incomplete_set.insert(IncompleteSiteKey::new(
            first.file_id,
            ByteSpan::new(0, 0),
            IncompleteCode::MissingBuildMetadata,
            None,
        ));
    }

    // 1. Build project Class Hierarchy (CHA) tables.
    let mut class_bases: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut class_subclasses: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut class_virtuals: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut short_to_quals: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    // The definitions of each class.
    let mut classes_named: FxHashMap<&str, Vec<&CppClassSummary>> = FxHashMap::default();

    for summary in &sorted {
        for cls in &summary.classes {
            if cls.members.is_some() {
                let definitions = classes_named.entry(&cls.qualified_name).or_default();
                definitions.push(cls);
            }
            short_to_quals
                .entry(cls.short_name.clone())
                .or_default()
                .insert(cls.qualified_name.clone());
            class_bases.entry(cls.qualified_name.clone()).or_default();
            class_virtuals
                .entry(cls.qualified_name.clone())
                .or_default()
                .extend(cls.virtual_methods.iter().cloned());
            let cls_ns = cls.qualified_name.rsplit_once("::").map(|(ns, _)| ns);
            for base in &cls.bases {
                let norm_base = strip_template_args(base).to_string();
                let qual_base = if let Some(ns) = cls_ns
                    && !norm_base.contains("::")
                {
                    format!("{ns}::{norm_base}")
                } else {
                    norm_base.clone()
                };
                class_bases
                    .entry(cls.qualified_name.clone())
                    .or_default()
                    .insert(qual_base.clone());
                class_subclasses
                    .entry(qual_base.clone())
                    .or_default()
                    .insert(cls.qualified_name.clone());
                // Also index by short base name in case a subclass omits namespace qualification.
                let base_short = short_cpp_name(&norm_base).to_string();
                if base_short != qual_base {
                    class_subclasses
                        .entry(base_short)
                        .or_default()
                        .insert(cls.qualified_name.clone());
                }
            }
        }
    }

    // 2. Register every callable as a `FuncId` and index free functions + class methods.
    struct IndexedFunc<'a> {
        fid: FuncId,
        file: FileId,
        f: &'a CppFuncSummary,
    }

    let mut funcs: Vec<FuncMeta> = Vec::new();
    let mut indexed_funcs: Vec<IndexedFunc<'_>> = Vec::new();
    let mut local_to_func: BTreeMap<(FileId, CallableId), FuncId> = BTreeMap::new();

    // Free functions indexed by `(namespace, short_name)` -> list of IndexedFunc indices.
    let mut free_by_ns_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    // Methods/ctors/dtors indexed by `(class_name, short_name)` -> list of IndexedFunc indices.
    let mut methods_by_class_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();

    for summary in &sorted {
        for inc in &summary.incomplete {
            incomplete_set.insert(*inc);
        }
        for f in &summary.funcs {
            let fid = FuncId(funcs.len() as u32);
            funcs.push(FuncMeta {
                id: fid,
                file: summary.file_id,
                callable: f.callable,
                name: f.short_name.clone(),
                qualified_name: f.full_name.clone(),
                class_name: f.class_name.clone(),
                param_count: f.total_param_count,
                param_names: f.param_names.clone(),
                is_method: f.is_method,
                is_pointer_receiver: f.is_method,
                is_decorated: false,
                is_module: false,
                origin: f.origin,
            });
            local_to_func.insert((summary.file_id, f.callable), fid);

            let idx = indexed_funcs.len();
            indexed_funcs.push(IndexedFunc {
                fid,
                file: summary.file_id,
                f,
            });

            if let Some(ref cls) = f.class_name {
                if let Some(ref sn) = f.short_name {
                    let clean_cls = strip_template_args(cls).to_string();
                    if f.is_virtual || f.is_override {
                        class_virtuals
                            .entry(clean_cls.clone())
                            .or_default()
                            .insert(sn.clone());
                    }
                    methods_by_class_name
                        .entry((clean_cls.clone(), sn.clone()))
                        .or_default()
                        .push(idx);
                    let cls_short = short_cpp_name(&clean_cls).to_string();
                    if cls_short != clean_cls {
                        methods_by_class_name
                            .entry((cls_short, sn.clone()))
                            .or_default()
                            .push(idx);
                    }
                }
            } else if let Some(ref sn) = f.short_name {
                free_by_ns_name
                    .entry((f.namespace.clone(), sn.clone()))
                    .or_default()
                    .push(idx);
            }
        }
    }

    // Helper: canonicalize a class name relative to a caller's namespace.
    let resolve_class_name = |raw: &str, caller_ns: &str| -> String {
        let norm_owned = normalize_cpp_type(raw);
        let base = strip_template_args(strip_ptr(&norm_owned));
        if !caller_ns.is_empty() && !base.contains("::") {
            let qual = format!("{caller_ns}::{base}");
            if class_bases.contains_key(&qual) || class_subclasses.contains_key(&qual) {
                return qual;
            }
        }
        if class_bases.contains_key(base) || class_subclasses.contains_key(base) {
            return base.to_string();
        }
        if let Some(quals) = short_to_quals.get(base)
            && quals.len() == 1
        {
            return quals.iter().next().unwrap().clone();
        }
        base.to_string()
    };

    // Helper: transitive subclasses via BFS (CHA).
    let transitive_subclasses = |root_cls: &str| -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::new();
        seen.insert(root_cls.to_string());
        q.push_back(root_cls.to_string());
        while let Some(cur) = q.pop_front() {
            if let Some(subs) = class_subclasses.get(&cur) {
                for sub in subs {
                    if seen.insert(sub.clone()) {
                        q.push_back(sub.clone());
                    }
                }
            }
            let cur_short = short_cpp_name(&cur);
            if cur_short != cur
                && let Some(subs) = class_subclasses.get(cur_short)
            {
                for sub in subs {
                    if seen.insert(sub.clone()) {
                        q.push_back(sub.clone());
                    }
                }
            }
        }
        seen.into_iter().collect()
    };

    // Helper: transitive base classes via BFS (for finding inherited virtual/non-virtual methods).
    let transitive_bases = |root_cls: &str| -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        let mut q = VecDeque::new();
        seen.insert(root_cls.to_string());
        q.push_back(root_cls.to_string());
        while let Some(cur) = q.pop_front() {
            order.push(cur.clone());
            if let Some(bases) = class_bases.get(&cur) {
                for b in bases {
                    if seen.insert(b.clone()) {
                        q.push_back(b.clone());
                    }
                }
            }
        }
        order
    };

    // Helper: whether `name` may be a member of `class` or of one of its bases, as it may if one of
    // them is not in the scan.
    let may_have_member = |class: &str, name: &str| -> bool {
        let mut seen = FxHashSet::default();
        let mut pending = vec![strip_template_args(class).to_string()];
        while let Some(cur) = pending.pop() {
            let known = classes_named.get(cur.as_str()).or_else(|| {
                let quals = short_to_quals.get(short_cpp_name(&cur))?;
                quals
                    .iter()
                    .find_map(|qual| classes_named.get(qual.as_str()))
            });
            let Some(classes) = known else {
                return true;
            };
            for class in classes {
                if class
                    .members
                    .as_ref()
                    .is_some_and(|members| members.iter().any(|(member, _)| member == name))
                {
                    return true;
                }
                let bases = class
                    .bases
                    .iter()
                    .filter(|&base| seen.insert(base.as_str()));
                pending.extend(bases.map(|base| strip_template_args(base).to_string()));
            }
        }
        false
    };

    let is_method_virtual_in_hierarchy = |root_cls: &str, method: &str| -> bool {
        // Check root + bases.
        for cls in transitive_bases(root_cls) {
            if class_virtuals.get(&cls).is_some_and(|s| s.contains(method)) {
                return true;
            }
        }
        // Check subclasses (`override` / `virtual` declared on derived).
        for cls in transitive_subclasses(root_cls) {
            if class_virtuals.get(&cls).is_some_and(|s| s.contains(method)) {
                return true;
            }
        }
        false
    };

    // Helper: declared-type + arity overload filter (NO implicit conversions, NO ADL).
    let best_overloads = |visible: &[usize],
                          tu_file: FileId,
                          arg_count: usize,
                          arg_types: &[Option<String>]|
     -> (Vec<FuncId>, bool) {
        let arity_ok: Vec<&IndexedFunc<'_>> = visible
            .iter()
            .map(|&idx| &indexed_funcs[idx])
            .filter(|cand| cand.f.explicit_param_count == arg_count)
            .collect();

        if arity_ok.is_empty() {
            return (Vec::new(), false);
        }

        // Score each candidate against declared parameter types.
        // - Exact normalized type match: strict win.
        // - Template (`is_template`): wildcard match for type params.
        // - Unknown call argument type (`None`): wildcard match (may tie -> PolymorphicMayTaint!).
        // - Known call argument type mismatching non-template param type: REJECT (no implicit conversions!).
        let mut exact_matches: Vec<&IndexedFunc<'_>> = Vec::new();
        let mut wildcard_matches: Vec<&IndexedFunc<'_>> = Vec::new();

        for cand in arity_ok {
            let mut rejected = false;
            let mut used_wildcard = cand.f.is_template;

            for i in 0..arg_count {
                let param_ty = cand.f.param_types.get(i).map(String::as_str).unwrap_or("");
                let norm_param = normalize_cpp_type(param_ty);
                let arg_ty = arg_types.get(i).and_then(|a| a.as_deref());

                match arg_ty {
                    Some(at) => {
                        let norm_arg = normalize_cpp_type(at);
                        if cand.f.is_template {
                            // Template definitions summarize generically ignoring template type arguments.
                            used_wildcard = true;
                        } else if norm_param == norm_arg
                            || strip_template_args(&norm_param) == strip_template_args(&norm_arg)
                                && norm_param.contains('<')
                                && norm_arg.contains('<')
                        {
                            // Exact normalized type match.
                        } else {
                            // Strict: NO implicit conversions (e.g., `int` does NOT match `char*`).
                            rejected = true;
                            break;
                        }
                    }
                    None => {
                        used_wildcard = true;
                    }
                }
            }

            if !rejected {
                if !used_wildcard {
                    exact_matches.push(cand);
                } else {
                    wildcard_matches.push(cand);
                }
            }
        }

        let winners = if !exact_matches.is_empty() {
            exact_matches
        } else {
            wildcard_matches
        };

        // Deduplicate identical definitions sharing `(origin.file, origin.range)` (header includes),
        // preferring the caller's own TU instance when present.
        let mut by_origin: BTreeMap<(FileId, ByteSpan), FuncId> = BTreeMap::new();
        for cand in winners {
            let key = (cand.f.origin.file, cand.f.origin.range);
            match by_origin.entry(key) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(cand.fid);
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if cand.file == tu_file {
                        o.insert(cand.fid);
                    }
                }
            }
        }
        let mut targets: Vec<FuncId> = by_origin.into_values().collect();
        targets.sort_unstable();
        targets.dedup();
        let tied = targets.len() > 1;
        (targets, tied)
    };

    let max_poly = config.max_polymorphic_targets.max(1) as usize;
    let mut call_graph = CallGraph::new();

    // 3. Populate call graph edges across all translation units.
    let internal = indexed_funcs.iter().filter(|cand| cand.f.is_internal);
    let functions: FxHashSet<&str> = internal
        .filter_map(|cand| cand.f.short_name.as_deref())
        .collect();
    let lookup_files = sorted.iter().map(|s| {
        let names = s.other_names.iter().map(String::as_str);
        let mut other_names: Vec<Cow<'_, str>> = names
            .filter(|&name| functions.contains(name))
            .map(Cow::from)
            .collect();
        // A member that the class only declares goes by `C::f`.
        for class in &s.classes {
            for (name, has_body) in class.members.iter().flatten() {
                if !has_body && functions.contains(name.as_str()) {
                    other_names.push(format!("{}::{name}", class.short_name).into());
                }
            }
        }
        LookupFile {
            file: s.file_id,
            path: &s.rel_path,
            unresolved: &s.unresolved_includes,
            other_names,
        }
    });
    let lookup = HeaderLookup::new(lookup_files.collect());
    for summary in &sorted {
        let text = LazyCell::new(|| lookup.text_of(summary.file_id));
        for f in &summary.funcs {
            let Some(&caller_fid) = local_to_func.get(&(summary.file_id, f.callable)) else {
                continue;
            };
            let caller = (summary.file_id, f.callable);
            for (key, site) in inner_call_sites(&local_to_func, caller, &f.inner_calls) {
                call_graph.insert_site(key, site);
            }
            for call in &f.calls {
                let site_key = CallSiteKey::new(summary.file_id, f.callable, call.instr);
                let Some(ref raw_callee) = call.callee_name else {
                    // Dynamic / indirect call (function pointer, member pointer, callable expr):
                    // never silently skip (ADR 0002).
                    if !summary
                        .matched_indirect_sites
                        .contains(&(f.callable, call.instr))
                    {
                        incomplete_set.insert(IncompleteSiteKey::new(
                            call.origin.file,
                            call.origin.range,
                            IncompleteCode::DynamicDispatchOrReflection,
                            None,
                        ));
                    }
                    call_graph.insert_site(
                        site_key,
                        CallSiteMeta {
                            caller: caller_fid,
                            resolution: CallResolution::Unresolved(
                                IncompleteCode::DynamicDispatchOrReflection,
                            ),
                            receiver_binds_self: false,
                            origin: call.origin,
                        },
                    );
                    continue;
                };
                let callee_clean = strip_template_args(raw_callee);
                // The functions among `candidates` that the call may mean. `names` are what they go
                // by, and `may_differ` says that the name may mean something else here.
                let find_targets = |candidates: &[usize],
                                    names: &[&str],
                                    may_differ: bool,
                                    arg_types: &[Option<String>],
                                    incomplete: &mut BTreeSet<IncompleteSiteKey>|
                 -> Found {
                    let best = |visible: &[usize]| {
                        best_overloads(visible, summary.file_id, arg_types.len(), arg_types)
                    };
                    let visible_if = |keep: &dyn Fn(&IndexedFunc<'_>) -> bool| -> Vec<usize> {
                        let all = candidates.iter().copied();
                        all.filter(|&idx| keep(&indexed_funcs[idx])).collect()
                    };
                    // Internal functions are strictly TU-local.
                    let own =
                        visible_if(&|cand| !cand.f.is_internal || cand.file == summary.file_id);
                    let (targets, tied) = best(&own);
                    let own = Found {
                        targets,
                        tied,
                        certain: None,
                    };
                    // Those of a header whose `#include` was not found come last, and what is
                    // known about a library function goes before them.
                    if !own.targets.is_empty() || is_known_library_call(call) {
                        return own;
                    }
                    let in_text = visible_if(&|cand| {
                        cand.f.is_internal && lookup.may_include(&text, cand.file)
                    });
                    // An overload is chosen for each header on its own, since only one of several
                    // may be meant.
                    let by_file =
                        in_text.chunk_by(|&a, &b| indexed_funcs[a].file == indexed_funcs[b].file);
                    let candidates = by_file.map(|of_file| {
                        let fitting = best(of_file).0.into_iter().map(|func| func.0 as usize);
                        Fitting {
                            file: indexed_funcs[of_file[0]].file,
                            always: fitting
                                .clone()
                                .all(|idx| !indexed_funcs[idx].f.is_conditional),
                            funcs: fitting
                                .map(|idx| (indexed_funcs[idx].fid, indexed_funcs[idx].f.origin))
                                .collect(),
                        }
                    });
                    let Some(mut guess) = lookup.guess(&text, names, max_poly, candidates) else {
                        return own;
                    };
                    guess.certain &= !may_differ;
                    Found {
                        tied: guess.targets.len() > 1,
                        certain: Some(guess.certain),
                        targets: guess.record(call.origin, incomplete).targets().to_vec(),
                    }
                };

                // A cast to a class with a constructor constructs it, like `W(x)`.
                let cast_builds_class = callee_clean == "static_cast"
                    && call.receiver_type.as_deref().is_some_and(|target| {
                        let cls = resolve_class_name(target, &f.namespace);
                        let short = short_cpp_name(&cls).to_string();
                        methods_by_class_name.contains_key(&(cls, short))
                    });

                // Case A: Constructor call (`Widget w(src);` or `new Widget(src)`).
                if call.is_ctor || cast_builds_class {
                    let cls_raw = call.receiver_type.as_deref().unwrap_or_else(|| {
                        callee_clean
                            .rsplit_once("::")
                            .map_or(callee_clean, |(c, _)| c)
                    });
                    let cls = resolve_class_name(cls_raw, &f.namespace);
                    let short = short_cpp_name(&cls).to_string();
                    let member = format!("{short}::{short}");
                    if let Some(cands) = methods_by_class_name.get(&(cls, short)) {
                        let Found {
                            mut targets,
                            tied,
                            certain,
                        } = find_targets(
                            cands,
                            &[&member],
                            false,
                            &call.arg_types,
                            &mut incomplete_set,
                        );
                        if !targets.is_empty() {
                            if targets.len() > max_poly {
                                targets.truncate(max_poly);
                                incomplete_set.insert(IncompleteSiteKey::new(
                                    call.origin.file,
                                    call.origin.range,
                                    IncompleteCode::PolymorphicTargetBudgetExceeded,
                                    None,
                                ));
                            }
                            if tied {
                                incomplete_set.insert(IncompleteSiteKey::new(
                                    call.origin.file,
                                    call.origin.range,
                                    IncompleteCode::AmbiguousExternalDefinition,
                                    None,
                                ));
                            }
                            let resolution = resolution_of(targets, false, certain);
                            call_graph.insert_site(
                                site_key,
                                CallSiteMeta {
                                    caller: caller_fid,
                                    resolution,
                                    receiver_binds_self: true,
                                    origin: call.origin,
                                },
                            );
                        }
                    }
                    continue;
                }

                // Case B: RAII destructor call (`~Guard(&g)`).
                if call.is_dtor {
                    let cls_raw = call.receiver_type.as_deref().unwrap_or_else(|| {
                        callee_clean
                            .rsplit_once("::")
                            .map_or(callee_clean, |(c, _)| c)
                    });
                    let cls = resolve_class_name(cls_raw, &f.namespace);
                    let short = format!("~{}", short_cpp_name(&cls));
                    let member = format!("{}::{short}", short_cpp_name(&cls));
                    if let Some(cands) = methods_by_class_name.get(&(cls, short)) {
                        let Found {
                            mut targets,
                            certain,
                            ..
                        } = find_targets(cands, &[&member], false, &[], &mut incomplete_set);
                        if !targets.is_empty() {
                            if targets.len() > max_poly {
                                targets.truncate(max_poly);
                                incomplete_set.insert(IncompleteSiteKey::new(
                                    call.origin.file,
                                    call.origin.range,
                                    IncompleteCode::PolymorphicTargetBudgetExceeded,
                                    None,
                                ));
                            }
                            let resolution = resolution_of(targets, false, certain);
                            call_graph.insert_site(
                                site_key,
                                CallSiteMeta {
                                    caller: caller_fid,
                                    resolution,
                                    receiver_binds_self: true,
                                    origin: call.origin,
                                },
                            );
                        }
                    }
                    continue;
                }

                // Case C: Method call (`obj.m(...)`, `ptr->m(...)`, `this->m(...)`, or implicit `this`).
                if call.is_method {
                    let method_short = short_cpp_name(callee_clean).to_string();
                    let Some(ref recv_ty) = call.receiver_type else {
                        // Method call on an unknown receiver type: never silently skip (ADR 0002).
                        if !summary
                            .matched_indirect_sites
                            .contains(&(f.callable, call.instr))
                        {
                            incomplete_set.insert(IncompleteSiteKey::new(
                                call.origin.file,
                                call.origin.range,
                                IncompleteCode::DynamicDispatchOrReflection,
                                None,
                            ));
                        }
                        call_graph.insert_site(
                            site_key,
                            CallSiteMeta {
                                caller: caller_fid,
                                resolution: CallResolution::Unresolved(
                                    IncompleteCode::DynamicDispatchOrReflection,
                                ),
                                receiver_binds_self: true,
                                origin: call.origin,
                            },
                        );
                        continue;
                    };
                    let cls = resolve_class_name(recv_ty, &f.namespace);
                    let is_virt = is_method_virtual_in_hierarchy(&cls, &method_short);

                    let mut target_fids: Vec<FuncId> = Vec::new();
                    let mut tied = false;
                    let mut certain = None;
                    let mut find_member = |cls: &str, cands: &[usize]| {
                        let member = format!("{}::{method_short}", short_cpp_name(cls));
                        find_targets(
                            cands,
                            &[&method_short, &member],
                            false,
                            &call.arg_types,
                            &mut incomplete_set,
                        )
                    };

                    if is_virt {
                        // Bounded project CHA: collect matching overrides from `cls` and all transitive subclasses.
                        let hierarchy = transitive_subclasses(&cls);
                        let mut by_origin: BTreeMap<(FileId, ByteSpan), FuncId> = BTreeMap::new();
                        for sub in &hierarchy {
                            if let Some(cands) =
                                methods_by_class_name.get(&(sub.clone(), method_short.clone()))
                            {
                                let found = find_member(sub, cands);
                                tied |= found.tied;
                                certain = both_certain(certain, found.certain);
                                for tid in found.targets {
                                    let fm = &funcs[tid.0 as usize];
                                    by_origin
                                        .entry((fm.origin.file, fm.origin.range))
                                        .or_insert(tid);
                                }
                            }
                        }
                        // If no subclass implemented it, check base classes.
                        if by_origin.is_empty() {
                            for base in transitive_bases(&cls) {
                                if let Some(cands) =
                                    methods_by_class_name.get(&(base.clone(), method_short.clone()))
                                {
                                    let found = find_member(&base, cands);
                                    tied |= found.tied;
                                    certain = both_certain(certain, found.certain);
                                    for tid in found.targets {
                                        let fm = &funcs[tid.0 as usize];
                                        by_origin
                                            .entry((fm.origin.file, fm.origin.range))
                                            .or_insert(tid);
                                    }
                                    if !by_origin.is_empty() {
                                        break;
                                    }
                                }
                            }
                        }
                        target_fids = by_origin.into_values().collect();
                    } else {
                        // Non-virtual method: closest matching class in `cls` -> bases chain.
                        for cur in transitive_bases(&cls) {
                            if let Some(cands) =
                                methods_by_class_name.get(&(cur.clone(), method_short.clone()))
                            {
                                let found = find_member(&cur, cands);
                                if !found.targets.is_empty() {
                                    target_fids = found.targets;
                                    tied = found.tied;
                                    certain = found.certain;
                                    break;
                                }
                            }
                        }
                    }

                    target_fids.sort_unstable();
                    target_fids.dedup();
                    if !target_fids.is_empty() {
                        if target_fids.len() > max_poly {
                            target_fids.truncate(max_poly);
                            incomplete_set.insert(IncompleteSiteKey::new(
                                call.origin.file,
                                call.origin.range,
                                IncompleteCode::PolymorphicTargetBudgetExceeded,
                                None,
                            ));
                        }
                        if tied && !is_virt {
                            incomplete_set.insert(IncompleteSiteKey::new(
                                call.origin.file,
                                call.origin.range,
                                IncompleteCode::AmbiguousExternalDefinition,
                                None,
                            ));
                        }
                        let resolution = resolution_of(target_fids, is_virt, certain);
                        call_graph.insert_site(
                            site_key,
                            CallSiteMeta {
                                caller: caller_fid,
                                resolution,
                                receiver_binds_self: true,
                                origin: call.origin,
                            },
                        );
                    }
                    continue;
                }

                // A cast or other built-in operator written as a call passes its value through.
                if is_cpp_conversion(callee_clean) {
                    call_graph.insert_site(
                        site_key,
                        CallSiteMeta {
                            caller: caller_fid,
                            resolution: CallResolution::Resolved(Vec::new()),
                            receiver_binds_self: false,
                            origin: call.origin,
                        },
                    );
                    continue;
                }

                // Case D: Qualified (`ns::f`, `::f`, `Widget::helper`) or unqualified free call (`f`).
                let mut candidate_idxs: Vec<usize> = Vec::new();
                if let Some((scope, short)) = callee_clean.rsplit_once("::") {
                    let scope = scope.trim_start_matches("::");
                    if scope.is_empty() {
                        // Global scope `::f`.
                        if let Some(list) = free_by_ns_name.get(&(String::new(), short.to_string()))
                        {
                            candidate_idxs.extend_from_slice(list);
                        }
                    } else if let Some(list) =
                        free_by_ns_name.get(&(scope.to_string(), short.to_string()))
                    {
                        candidate_idxs.extend_from_slice(list);
                    } else {
                        // Nested namespace relative to caller (`a::b::f` from inside `a`).
                        if !f.namespace.is_empty() {
                            let nested = format!("{}::{scope}", f.namespace);
                            if let Some(list) = free_by_ns_name.get(&(nested, short.to_string())) {
                                candidate_idxs.extend_from_slice(list);
                            }
                        }
                        // Static class method call (`Widget::helper(...)`).
                        if candidate_idxs.is_empty()
                            && let Some(list) =
                                methods_by_class_name.get(&(scope.to_string(), short.to_string()))
                        {
                            for &idx in list {
                                if !indexed_funcs[idx].f.is_method {
                                    candidate_idxs.push(idx);
                                }
                            }
                        }
                    }
                } else {
                    // Unqualified call precedence (ADR 0002):
                    // 1. Explicit `using ns::f;` declarations at the current scope (so global
                    //    functions never shadow `using ns::f;`).
                    for ud in &f.using_decls {
                        if let Some((ns, short)) = ud.rsplit_once("::")
                            && short == callee_clean
                            && let Some(list) =
                                free_by_ns_name.get(&(ns.to_string(), short.to_string()))
                        {
                            candidate_idxs.extend_from_slice(list);
                        }
                    }
                    // 2. Inside a class method, same-class static helpers.
                    if candidate_idxs.is_empty()
                        && let Some(ref cls) = f.class_name
                        && let Some(list) =
                            methods_by_class_name.get(&(cls.clone(), callee_clean.to_string()))
                    {
                        for &idx in list {
                            if !indexed_funcs[idx].f.is_method {
                                candidate_idxs.push(idx);
                            }
                        }
                    }
                    // 3. Enclosing namespaces from innermost to outermost (before global `""`).
                    if candidate_idxs.is_empty() {
                        let mut ns = f.namespace.as_str();
                        while !ns.is_empty() {
                            if let Some(list) =
                                free_by_ns_name.get(&(ns.to_string(), callee_clean.to_string()))
                            {
                                candidate_idxs.extend_from_slice(list);
                                break;
                            }
                            ns = ns.rsplit_once("::").map_or("", |(parent, _)| parent);
                        }
                    }
                    // 4. `using namespace ns;` directives.
                    for un in &f.using_namespaces {
                        if let Some(list) =
                            free_by_ns_name.get(&(un.clone(), callee_clean.to_string()))
                        {
                            candidate_idxs.extend_from_slice(list);
                        }
                    }
                    // 5. Global namespace fallback.
                    if candidate_idxs.is_empty()
                        && let Some(list) =
                            free_by_ns_name.get(&(String::new(), callee_clean.to_string()))
                    {
                        candidate_idxs.extend_from_slice(list);
                    }
                }

                if !candidate_idxs.is_empty() {
                    candidate_idxs.sort_unstable();
                    candidate_idxs.dedup();
                    let short = short_cpp_name(callee_clean);
                    let class = indexed_funcs[candidate_idxs[0]].f.class_name.as_deref();
                    let member = class.map(|cls| format!("{}::{short}", short_cpp_name(cls)));
                    let names = [Some(short), member.as_deref()];
                    let names: Vec<&str> = names.into_iter().flatten().collect();
                    // Inside a class an unqualified name means a member first.
                    let may_be_member = class.is_none()
                        && !callee_clean.contains("::")
                        && f.class_name
                            .as_deref()
                            .is_some_and(|cls| may_have_member(cls, short));
                    let Found {
                        mut targets,
                        tied,
                        certain,
                    } = find_targets(
                        &candidate_idxs,
                        &names,
                        may_be_member,
                        &call.arg_types,
                        &mut incomplete_set,
                    );
                    if !targets.is_empty() {
                        if targets.len() > max_poly {
                            targets.truncate(max_poly);
                            incomplete_set.insert(IncompleteSiteKey::new(
                                call.origin.file,
                                call.origin.range,
                                IncompleteCode::PolymorphicTargetBudgetExceeded,
                                None,
                            ));
                        }
                        if tied {
                            incomplete_set.insert(IncompleteSiteKey::new(
                                call.origin.file,
                                call.origin.range,
                                IncompleteCode::AmbiguousExternalDefinition,
                                None,
                            ));
                        }
                        let resolution = resolution_of(targets, false, certain);
                        call_graph.insert_site(
                            site_key,
                            CallSiteMeta {
                                caller: caller_fid,
                                resolution,
                                receiver_binds_self: false,
                                origin: call.origin,
                            },
                        );
                    }
                }
            }
        }
    }

    // Record every remaining call: the solver reports the ones a tainted value reaches.
    for summary in &sorted {
        for f in &summary.funcs {
            let Some(&caller) = local_to_func.get(&(summary.file_id, f.callable)) else {
                continue;
            };
            for call in &f.calls {
                let site_key = CallSiteKey::new(summary.file_id, f.callable, call.instr);
                if call_graph.site(&site_key).is_some() {
                    continue;
                }
                call_graph.insert_site(
                    site_key,
                    CallSiteMeta {
                        caller,
                        resolution: unknown_callee_resolution(is_known_library_call(call)),
                        receiver_binds_self: false,
                        origin: call.origin,
                    },
                );
            }
        }
    }

    ProgramModel {
        funcs,
        local_to_func,
        call_graph,
        probed_missing_paths,
        resolved_roots: Vec::new(),
        incomplete: incomplete_set.into_iter().collect(),
    }
}

/// The functions a call may mean.
struct Found {
    targets: Vec<FuncId>,
    tied: bool,
    /// Set when they come from headers that were guessed: whether the call surely means one.
    certain: Option<bool>,
}

/// Joins [`Found::certain`] of two sets of targets.
fn both_certain(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a && b),
        (a, b) => a.or(b),
    }
}

fn resolution_of(targets: Vec<FuncId>, is_virtual: bool, certain: Option<bool>) -> CallResolution {
    match certain {
        Some(certain) => CallResolution::Guessed { targets, certain },
        None if is_virtual || targets.len() > 1 => CallResolution::PolymorphicMayTaint(targets),
        None => CallResolution::Resolved(targets),
    }
}

/// Whether a call by this name is a conversion to a built-in or standard type, or an operator
/// spelled like a call. None of these names can be a function of the project.
fn is_cpp_conversion(name: &str) -> bool {
    let name = name.trim_start_matches("::");
    let name = name.strip_prefix("std::").unwrap_or(name);
    is_builtin_type_word(name)
        || matches!(
            name,
            "static_cast"
                | "dynamic_cast"
                | "const_cast"
                | "reinterpret_cast"
                | "typeid"
                | "noexcept"
                | "decltype"
                | "size_t"
                | "ssize_t"
                | "ptrdiff_t"
                | "intptr_t"
                | "uintptr_t"
                | "int8_t"
                | "int16_t"
                | "int32_t"
                | "int64_t"
                | "uint8_t"
                | "uint16_t"
                | "uint32_t"
                | "uint64_t"
        )
}

/// Whether `word` is one of the keywords that name a built-in type, alone or together.
pub(crate) fn is_builtin_type_word(word: &str) -> bool {
    matches!(
        word,
        "bool"
            | "char"
            | "wchar_t"
            | "char8_t"
            | "char16_t"
            | "char32_t"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "unsigned"
            | "float"
            | "double"
    )
}

/// Whether an unresolved call is a C or C++ library function whose effect is known: it only
/// returns a value derived from its receiver and arguments.
fn is_known_library_call(call: &CppCallHint) -> bool {
    let Some(name) = call.callee_name.as_deref() else {
        return false;
    };
    let name = strip_template_args(name);
    if call.is_method {
        let on_std_type = call
            .receiver_type
            .as_deref()
            .is_some_and(|t| t.starts_with("std::") || t.starts_with("string"));
        return on_std_type
            && matches!(
                short_cpp_name(name),
                "c_str" | "data" | "size" | "length" | "empty" | "begin" | "end" | "substr"
            );
    }
    let name = name.trim_start_matches("::");
    let name = name.strip_prefix("std::").unwrap_or(name);
    is_known_c_stdlib_fn(name)
        || matches!(
            name,
            "move"
                | "forward"
                | "to_string"
                | "string"
                | "string_view"
                | "make_pair"
                | "make_unique"
                | "make_shared"
        )
}
