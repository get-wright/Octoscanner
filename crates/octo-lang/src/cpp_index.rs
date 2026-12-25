//! Standalone C++ `ProgramIndex` / `LanguageIndexAdapter` implementing:
//! - Declared-type & arity overload resolution in lexical, namespace, and `using` scope
//!   (stripping cv-qualifiers/`&`/`const`; NO implicit conversions or ADL per ADR 0002;
//!   unioning remaining ties as `PolymorphicMayTaint` + **Precision-tier gap**)
//! - Bounded project Class Hierarchy Analysis (CHA) for virtual method calls
//!   (honoring `max_polymorphic_targets`)
//! - Generic template summaries (ignoring template type args during call matching)
//! - Constructor & destructor resolution with a bound `self`
//! - Internal linkage isolation (`static` and anonymous `namespace { ... }`). The text of a header
//!   is part of the including file: when an `#include` was not found, a call that nothing else
//!   resolves reaches the internal functions of the scanned files the include may mean.

use crate::c_index::{is_known_c_stdlib_fn, names_given_to_others, unknown_callee_resolution};
use crate::cpp_cfg::{
    CppCallKind, CppFileCfgs, CppProjectTypes, as_namespace_def, extract_class_name,
    extract_declarator_ident, find_class_body, find_func_def_header, is_cpp_name_node, is_fn_proto,
    is_template_decl, lower_cpp_file_with_types, normalize_cpp_type, short_cpp_name, strip_ptr,
    strip_template_args, without_value,
};
use crate::cpp_names::written_name;
use crate::header_lookup::{Fitting, HeaderLookup, IncludeFacts, LookupFile, UnresolvedInclude};
use crate::nesting::{InnerCall, inner_call_sites, inner_calls};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, CallGraph, CallResolution, CallSiteKey,
    CallSiteMeta, CallTarget, CallableId, ContainerKind, FileCfgs, FileId, FuncId, FuncMeta,
    IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey, NameUse, NormalizedAst, OriginSpan,
    ProgramModel, SelfArg, without_std_prefix,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Extracted class hierarchy metadata used by bounded project CHA.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CppClassSummary {
    pub qualified_name: String,
    pub short_name: String,
    pub bases: Vec<String>,
    pub virtual_methods: BTreeSet<String>,
    /// Names of the fields and methods the class itself declares, and where their body is, sorted.
    /// Each overload counts. `Base::f` stands for `using Base::f;`. `None` if this is only a declaration of
    /// the class.
    pub members: Option<Vec<(String, Body)>>,
}

/// Lightweight per-call hint extracted from a C++ `FunctionCfg`.
#[derive(Clone, Debug)]
pub struct CppCallHint {
    pub instr: IlNodeId,
    /// The names of the function called; several if a namespace passes it on from another. None if
    /// it is a value.
    pub callee_names: Vec<String>,
    pub is_ctor: bool,
    pub is_dtor: bool,
    pub is_method: bool,
    pub arg_types: Vec<Option<String>>,
    pub receiver_type: Option<String>,
    pub origin: OriginSpan,
}

/// Where the body of a member is.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Body {
    InClass,
    Elsewhere,
    /// It needs none: `= 0`, `= default` or `= delete`.
    Without,
}

/// Lightweight per-callable summary extracted from a C++ translation unit.
#[derive(Clone, Debug)]
pub struct CppFuncSummary {
    pub callable: CallableId,
    pub namespace: String,
    pub class_name: Option<String>,
    pub short_name: Option<String>,
    pub full_name: Option<String>,
    /// Explicit parameter count (EXCLUDING implicit `this` for methods/ctors/dtors).
    pub explicit_param_count: usize,
    /// Total parameter count (INCLUDING implicit `this` for methods/ctors/dtors).
    pub total_param_count: usize,
    pub param_names: Vec<String>,
    /// With a `&` at the end if the parameter is a reference to something that may change.
    pub param_types: Vec<String>,
    /// How many of the parameters have a default here. A declaration elsewhere may have more.
    pub default_count: usize,
    /// Whether the parameters end with `...` or a parameter pack.
    pub takes_more: bool,
    pub is_const: bool,
    pub is_method: bool,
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

/// The names of a function called as `name`: also those it is passed on from by a `using` or
/// another name of a namespace.
fn callee_names(ast: &NormalizedAst, callee: Option<AstNodeId>, name: &str) -> Vec<String> {
    // A name that starts with `::` may be the one of [`library_name`].
    let written = match callee.filter(|_| name.starts_with("::")) {
        Some(callee) => &written_name(ast, callee),
        None => name,
    };
    let recorded = callee.into_iter().flat_map(|callee| ast.names.of(callee));
    let found: Vec<NameUse> = recorded.filter(|name| name.certain).collect();
    let full = found.iter().map(|found| ast.names.text(found.name));
    let mut names: Vec<String> = full
        .map(|name| format!("::{}", name.replace('.', "::")))
        .collect();
    // No name is recorded for a function of the file's own global scope, nor for one that a
    // `using namespace` brings from another file.
    if !written.contains("::") || found.iter().all(|name| name.or_own) {
        // A `using` may bring what `::a::f` names, so only a found name is a full one.
        let path = written
            .strip_prefix("::")
            .filter(|path| path.contains("::"));
        names.push(path.unwrap_or(written).to_string());
    }
    names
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
                let callee_names = match &call.callee {
                    CallTarget::Direct {
                        name, origin_ast, ..
                    } => callee_names(ast, *origin_ast, name),
                    CallTarget::Dynamic(_) => Vec::new(),
                    CallTarget::Inner { .. } => continue,
                };
                let kind = meta
                    .call_kind
                    .get(&instr.id)
                    .copied()
                    .unwrap_or(CppCallKind::FreeOrQualified);
                let is_ctor = kind == CppCallKind::Ctor;
                let is_dtor = kind == CppCallKind::Dtor;
                let is_method = matches!(kind, CppCallKind::Method);
                let arg_types = meta
                    .call_arg_types
                    .get(&instr.id)
                    .cloned()
                    .unwrap_or_else(|| vec![None; call.args.len()]);
                let receiver_type = meta.call_receiver_types.get(&instr.id).cloned();

                calls.push(CppCallHint {
                    instr: instr.id,
                    callee_names,
                    is_ctor,
                    is_dtor,
                    is_method,
                    arg_types,
                    receiver_type,
                    origin: instr.origin,
                });
            }
        }

        funcs.push(CppFuncSummary {
            callable: cfg.callable,
            namespace: meta.namespace.clone(),
            class_name: meta.class_name.clone(),
            short_name: meta.short_name.clone(),
            full_name: cfg.name.clone(),
            explicit_param_count: meta.param_types.len(),
            total_param_count: cfg.params.len(),
            param_names,
            param_types: meta.param_types.clone(),
            default_count: meta.default_count,
            takes_more: meta.takes_more,
            is_const: meta.is_const,
            is_method: meta.is_method,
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
fn class_members(ast: &NormalizedAst, body: AstNodeId) -> Vec<(String, Body)> {
    let mut members = Vec::new();
    let mut pending = ast.child_ids(body).to_vec();
    while let Some(member) = pending.pop() {
        let kids = ast.child_ids(member);
        // The `0` of `= 0` stands alone in the declaration of a method.
        let end = kids.last().map_or("", |&last| ast.node_text(last).trim());
        let is_without = end.starts_with('=') || end == "0";
        if ast.node(member).kind == AstNodeKind::FunctionDef {
            if let Some((Some(name), _, _)) = find_func_def_header(ast, member) {
                let body = if is_without {
                    Body::Without
                } else {
                    Body::InClass
                };
                members.push((name, body));
            }
        } else if is_template_decl(ast, member) {
            pending.extend(kids);
        } else if ast.node(member).kind == AstNodeKind::Import {
            let names = kids.iter().filter(|&&kid| is_cpp_name_node(ast, kid));
            let names = names.map(|&name| ast.node_text(name).trim().to_string());
            members.extend(names.map(|name| (name, Body::Elsewhere)));
        } else {
            let declarators = kids
                .iter()
                .filter(|&&kid| ast.node(kid).kind != AstNodeKind::Operator)
                .skip(1);
            for &declarator in declarators {
                let Some(target) = without_value(ast, declarator) else {
                    continue;
                };
                let is_pure = is_without && is_fn_proto(ast, target);
                let body = if is_pure {
                    Body::Without
                } else {
                    Body::Elsewhere
                };
                if let Some(name) = extract_declarator_ident(ast, target, false) {
                    members.push((ast.node_text(name).trim().to_string(), body));
                }
            }
        }
    }
    members.sort_unstable();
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
                bases,
                virtual_methods,
                members: find_class_body(ast, node_id).map(|body| class_members(ast, body)),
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
    /// Maximum targets retained on a `PolymorphicMayTaint` call site.
    pub max_polymorphic_targets: u32,
    /// True when `compile_commands.json` / `compile_flags.txt` or CLI `-I`/`-D` were supplied.
    pub has_build_metadata_or_overrides: bool,
    /// Pre-recorded missing metadata paths (e.g. from `load_c_build_metadata`).
    pub probed_missing_paths: BTreeSet<String>,
}

impl Default for CppIndexConfig {
    fn default() -> Self {
        Self {
            max_polymorphic_targets: octo_core::limits::MAX_POLYMORPHIC_TARGETS,
            has_build_metadata_or_overrides: false,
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
) -> ProgramModel {
    let mut sorted: Vec<&CppFileIndexSummary> = summaries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let probed_missing_paths = config.probed_missing_paths.clone();
    let mut incomplete_set: BTreeSet<IncompleteSiteKey> = BTreeSet::new();

    if !config.has_build_metadata_or_overrides
        && let Some(first) = sorted.first()
    {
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

    // Helper: the classes in which `class` looks for `name` because of `using Base::name;`.
    let classes_used = |class: &str, name: &str| -> BTreeSet<String> {
        let definitions = classes_named.get(class).into_iter().flatten();
        let members = definitions.flat_map(|class| class.members.iter().flatten());
        let of_bases = members.filter_map(|(member, _)| member.rsplit_once("::"));
        let named: Vec<&str> = of_bases
            .filter(|(_, member)| *member == name)
            .map(|(base, _)| short_cpp_name(strip_template_args(base)))
            .collect();
        let mut bases = transitive_bases(class).split_off(1);
        bases.retain(|base| named.contains(&short_cpp_name(base)));
        bases
            .iter()
            .flat_map(|base| transitive_bases(base))
            .collect()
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

    // Helper: whether an `arg` is known to convert to a `param`, seen from `namespace`. Which
    // constructors and conversion operators a class has is not looked up.
    let conversion = |param: &str, arg: &str, namespace: &str| -> Fit {
        let is_std = |ty: &str| ty.starts_with("std::") && !is_number_type(ty);
        let is_basic = |ty: &str| is_number_type(ty) || ty.ends_with('*');
        let [param_class, arg_class] = [param, arg].map(|ty| resolve_class_name(ty, namespace));
        let is_known = |class: &String| class_bases.contains_key(class);
        // Another name may stand for any type.
        let is_open = |ty: &str, class: &String| !is_basic(ty) && !is_std(ty) && !is_known(class);
        let is_base = transitive_bases(&arg_class).contains(&param_class);
        let is_related = param == "void*" || is_base;
        let is_foreign = is_known(&param_class)
            || is_known(&arg_class)
            || is_std(param) && is_number_type(arg)
            || is_std(arg) && is_basic(param);
        if is_related || is_open(param, &param_class) || is_open(arg, &arg_class) || !is_foreign {
            Fit::Converted
        } else {
            Fit::Doubtful
        }
    };

    // Helper: identical definitions sharing `(origin.file, origin.range)` (header includes) once,
    // preferring the caller's own TU instance when present.
    let without_copies = |found: &[usize], tu_file: FileId| -> Vec<FuncId> {
        let mut by_origin: BTreeMap<(FileId, ByteSpan), FuncId> = BTreeMap::new();
        for cand in found.iter().map(|&idx| &indexed_funcs[idx]) {
            let key = (cand.f.origin.file, cand.f.origin.range);
            let known = by_origin.entry(key).or_insert(cand.fid);
            if cand.file == tu_file {
                *known = cand.fid;
            }
        }
        let mut targets: Vec<FuncId> = by_origin.into_values().collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    };

    // Helper: whether two types of parameters are the same. `None` if a name may stand for any.
    let same_type = |a: (&str, &str), b: (&str, &str)| -> Option<bool> {
        let [(a, is_changed_a, known_a), (b, is_changed_b, known_b)] =
            [a, b].map(|(ty, namespace)| {
                let name = normalize_cpp_type(ty);
                let base = name.trim_end_matches('*');
                let class = resolve_class_name(base, namespace);
                let is_known = !base.contains('<')
                    && (base == "void"
                        || class_bases.contains_key(&class)
                        || base.starts_with("std::") && !is_number_type(base));
                let words = basic_type(base).map(|words| words.join(" "));
                let known = words.or_else(|| is_known.then_some(class));
                let depth = name.len() - base.len();
                (
                    name.clone(),
                    ty.ends_with('&'),
                    known.map(|known| (known, depth)),
                )
            });
        let is_same = match (known_a, known_b) {
            _ if without_std_prefix(&a) == without_std_prefix(&b) => true,
            (Some(a), Some(b)) => a == b,
            _ => return None,
        };
        Some(is_same && is_changed_a == is_changed_b)
    };

    // Helper: whether two methods have the same signature, so that one hides or overrides the other.
    let same_signature = |a: usize, b: usize| -> Option<bool> {
        let [a, b] = [a, b].map(|idx| indexed_funcs[idx].f);
        let has_same_form = a.param_types.len() == b.param_types.len()
            && (a.takes_more, a.is_const) == (b.takes_more, b.is_const);
        let pairs = a.param_types.iter().zip(&b.param_types);
        let same: Vec<Option<bool>> = pairs
            .map(|(x, y)| same_type((x, &a.namespace), (y, &b.namespace)))
            .collect();
        if !has_same_form || same.contains(&Some(false)) {
            return Some(false);
        }
        (!same.contains(&None)).then_some(true)
    };

    let methods_of = |class: &str, name: &str| -> &[usize] {
        let methods = methods_by_class_name.get(&(class.to_string(), name.to_string()));
        methods.map_or(&[], Vec::as_slice)
    };

    // Helper: where the bodies of the members `name` are that the class itself declares.
    let declared = |class: &str, name: &str| -> Vec<Body> {
        let definitions = classes_named.get(class).into_iter().flatten();
        let members = definitions.map(|class| {
            let members = class.members.iter().flatten();
            let same_name = members.filter(|(member, _)| member == name);
            same_name.map(|(_, body)| *body).collect::<Vec<_>>()
        });
        members.max_by_key(Vec::len).unwrap_or_default()
    };

    // Helper: whether `class` declares a method `name` whose body is not in the scan.
    let lacks_body = |class: &str, name: &str| -> bool {
        let bodies = methods_of(class, name).iter().map(|&idx| {
            let origin = indexed_funcs[idx].f.origin;
            (origin.file, origin.range)
        });
        let mut declared = declared(class, name);
        declared.retain(|&body| body != Body::Without);
        declared.len() > bodies.collect::<BTreeSet<_>>().len()
    };

    // Helper: the methods `name` of `subclass` that override the method `base` of `class`, and
    // whether that is sure.
    let overrides_of =
        |base: usize, class: &str, subclass: &str, name: &str| -> (Vec<usize>, bool) {
            let which = |same: Option<bool>| -> Vec<usize> {
                let methods = methods_of(subclass, name).iter().copied();
                methods
                    .filter(|&idx| same_signature(base, idx) == same)
                    .collect()
            };
            let same = which(Some(true));
            if !same.is_empty() {
                return (same, true);
            }
            // One of them may have another name for the same type, unless it overrides another method.
            let mut open = which(None);
            let classes = transitive_bases(class);
            open.retain(|&idx| {
                let mut others = classes.iter().flat_map(|class| methods_of(class, name));
                !others.any(|&other| {
                    same_signature(other, idx) == Some(true)
                        && same_signature(other, base) == Some(false)
                })
            });
            let is_sure = open.is_empty();
            (open, is_sure)
        };

    // Helper: the overloads among `visible` that fit (NO ADL), and how well they do.
    let best_overloads =
        |visible: &[usize], tu_file: FileId, arg_types: &[Option<String>]| -> (Vec<FuncId>, Fit) {
            let overloads: Vec<_> = visible.iter().map(|&idx| indexed_funcs[idx].f).collect();
            let (winners, fit) = fitting_overloads(&overloads, arg_types, &conversion);

            let winners: Vec<usize> = winners.into_iter().map(|i| visible[i]).collect();
            (without_copies(&winners, tu_file), fit)
        };

    // Helper: the functions that `name` may mean in `f`: `ns::g`, `::g`, `Widget::helper` or `g`.
    let functions_named = |callee_clean: &str, f: &CppFuncSummary| -> Vec<usize> {
        let mut candidate_idxs: Vec<usize> = Vec::new();
        if let Some((scope, short)) = callee_clean.rsplit_once("::") {
            // `::a::f` is looked up nowhere else, `a::f` also from the caller's namespace.
            let is_full = callee_clean.starts_with("::");
            let scope = scope.trim_start_matches("::");
            let key = (scope.to_string(), short.to_string());
            let nested = (format!("{}::{scope}", f.namespace), short.to_string());
            if let Some(list) = free_by_ns_name.get(&key) {
                candidate_idxs.extend_from_slice(list);
            } else if !is_full && let Some(list) = free_by_ns_name.get(&nested) {
                candidate_idxs.extend_from_slice(list);
            } else if let Some(list) = methods_by_class_name.get(&key) {
                // Static class method call (`Widget::helper(...)`).
                let is_meant = |idx: &usize| {
                    let IndexedFunc { f, .. } = indexed_funcs[*idx];
                    let class = f.class_name.as_deref().map(strip_template_args);
                    !f.is_method && (!is_full || class == Some(scope))
                };
                candidate_idxs.extend(list.iter().copied().filter(is_meant));
            }
        } else {
            // Unqualified call precedence (ADR 0002):
            // 1. Explicit `using ns::f;` declarations at the current scope (so global
            //    functions never shadow `using ns::f;`).
            for ud in &f.using_decls {
                if let Some((ns, short)) = ud.rsplit_once("::")
                    && short == callee_clean
                    && let Some(list) = free_by_ns_name.get(&(ns.to_string(), short.to_string()))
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
                if let Some(list) = free_by_ns_name.get(&(un.clone(), callee_clean.to_string())) {
                    candidate_idxs.extend_from_slice(list);
                }
            }
            // 5. Global namespace fallback.
            if candidate_idxs.is_empty()
                && let Some(list) = free_by_ns_name.get(&(String::new(), callee_clean.to_string()))
            {
                candidate_idxs.extend_from_slice(list);
            }
        }
        candidate_idxs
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
            for (name, body) in class.members.iter().flatten() {
                if *body == Body::Elsewhere && functions.contains(name.as_str()) {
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
                let Some(raw_callee) = call.callee_names.first() else {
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
                            self_args: SelfArg::None.into(),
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
                    let best =
                        |visible: &[usize]| best_overloads(visible, summary.file_id, arg_types);
                    let visible_if = |keep: &dyn Fn(&IndexedFunc<'_>) -> bool| -> Vec<usize> {
                        let all = candidates.iter().copied();
                        all.filter(|&idx| keep(&indexed_funcs[idx])).collect()
                    };
                    // Internal functions are strictly TU-local.
                    let own =
                        visible_if(&|cand| !cand.f.is_internal || cand.file == summary.file_id);
                    let (targets, fit) = best(&own);
                    // The library function of that name may fit better.
                    let is_sure = |fit| match fit {
                        Fit::Exact | Fit::Unknown => true,
                        Fit::Converted => !is_known_library_call(call),
                        Fit::Doubtful => false,
                    };
                    let mut own = Found {
                        in_reach: !own.is_empty(),
                        tied: targets.len() > 1,
                        certain: (!is_sure(fit)).then_some(false),
                        targets,
                        fit,
                    };
                    // Those of a header whose `#include` was not found come last.
                    if !own.targets.is_empty() && own.fit <= Fit::Unknown {
                        return own;
                    }
                    let in_text = visible_if(&|cand| {
                        cand.f.is_internal && lookup.may_include(&text, cand.file)
                    });
                    own.in_reach |= !in_text.is_empty();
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
                    let guessed: Vec<usize> =
                        guess.targets.iter().map(|func| func.0 as usize).collect();
                    let fit = best(&guessed).1;
                    // The library function of that name may be meant as well.
                    guess.certain &= !may_differ
                        && !is_known_library_call(call)
                        && fit != Fit::Doubtful
                        && own.targets.is_empty();
                    own.certain = Some(guess.certain);
                    own.fit = fit;
                    let guess = guess.record(call.origin, incomplete);
                    own.targets.extend_from_slice(guess.targets());
                    own.tied = own.targets.len() > 1;
                    own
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
                    // A copy, also of a derived object, only runs a constructor that takes one.
                    let is_copy = |ty: &str| {
                        !ty.ends_with('*')
                            && transitive_bases(&resolve_class_name(ty, &f.namespace))
                                .contains(&cls)
                    };
                    let copies = matches!(&call.arg_types[..], [Some(ty)] if is_copy(ty));
                    let takes_copy = |idx: &usize| {
                        let f = indexed_funcs[*idx].f;
                        !copies
                            || f.is_template
                            || f.param_types.first().is_some_and(|ty| is_copy(ty))
                    };
                    let cands = methods_by_class_name.get(&(cls.clone(), short));
                    let cands = cands.map(|cands| {
                        let cands = cands.iter().copied();
                        cands.filter(takes_copy).collect::<Vec<usize>>()
                    });
                    if let Some(cands) = &cands {
                        let Found {
                            mut targets,
                            tied,
                            certain,
                            in_reach,
                            ..
                        } = find_targets(
                            cands,
                            &[&member],
                            false,
                            &call.arg_types,
                            &mut incomplete_set,
                        );
                        if in_reach {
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
                                    self_args: SelfArg::Bound.into(),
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
                                    self_args: SelfArg::Bound.into(),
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
                                self_args: SelfArg::Bound.into(),
                            },
                        );
                        continue;
                    };
                    let cls = resolve_class_name(recv_ty, &f.namespace);
                    let is_virt = is_method_virtual_in_hierarchy(&cls, &method_short);

                    let mut methods: Vec<usize> = Vec::new();
                    let mut certain = None;
                    let mut in_doubt = false;
                    // Adds the methods of `class` that fit. Returns whether one surely does.
                    let mut add_methods_of = |class: String, target_fids: &mut Vec<usize>| {
                        let member = format!("{}::{method_short}", short_cpp_name(&class));
                        let Some(cands) = methods_by_class_name.get(&(class, method_short.clone()))
                        else {
                            return false;
                        };
                        let found = find_targets(
                            cands,
                            &[&method_short, &member],
                            false,
                            &call.arg_types,
                            &mut incomplete_set,
                        );
                        let is_sure = !found.targets.is_empty() && found.fit != Fit::Doubtful;
                        if is_sure {
                            certain = both_certain(certain, found.certain);
                        }
                        in_doubt |= !is_sure;
                        // One with the same parameters in a class before hides it.
                        let is_hidden = |idx: &usize| {
                            let mut before = target_fids.iter();
                            before.any(|&other| same_signature(other, *idx) == Some(true))
                        };
                        let targets = found.targets.iter().map(|func| func.0 as usize);
                        let shown: Vec<usize> = targets.filter(|idx| !is_hidden(idx)).collect();
                        target_fids.extend(shown);
                        is_sure
                    };
                    // The closest class in `cls` -> bases chain hides its bases, except those that
                    // `using Base::f;` names.
                    let mut is_guess = false;
                    let mut is_only_declared = false;
                    let mut classes = VecDeque::from(transitive_bases(&cls));
                    while let Some(class) = classes.pop_front() {
                        let bases = transitive_bases(&class);
                        let used = classes_used(&class, &method_short);
                        let own = declared(&class, &method_short);
                        let hides_bases = used.is_empty() && !own.is_empty();
                        let is_found = add_methods_of(class, &mut methods);
                        is_only_declared |= own.iter().any(|&body| body != Body::InClass);
                        // What the class hides is only a guess, for lack of the method that is meant.
                        let is_pure = own.iter().all(|&body| body == Body::Without);
                        is_guess |= hides_bases && !is_found && !is_pure;
                        if is_found || !used.is_empty() || hides_bases && is_pure {
                            classes.retain(|class| used.contains(class) || !bases.contains(class));
                        }
                    }
                    // Only the overrides are in sight of a method that a base just declares.
                    if is_virt && (methods.is_empty() || is_only_declared) {
                        for sub in transitive_subclasses(&cls) {
                            add_methods_of(sub, &mut methods);
                        }
                    }

                    // Of the methods of several classes, those that fit best.
                    let (mut target_fids, fit) =
                        best_overloads(&methods, summary.file_id, &call.arg_types);
                    if is_virt {
                        // Bounded project CHA: what overrides them, whatever defaults it repeats.
                        let mut chosen: Vec<usize> =
                            target_fids.iter().map(|func| func.0 as usize).collect();
                        for sub in transitive_subclasses(&cls)
                            .iter()
                            .filter(|sub| **sub != cls)
                        {
                            for base in &target_fids {
                                let (mut overrides, is_sure) =
                                    overrides_of(base.0 as usize, &cls, sub, &method_short);
                                // Which base an internal class of another file has is not known.
                                let found = overrides.len();
                                overrides.retain(|&idx| {
                                    let cand = &indexed_funcs[idx];
                                    !cand.f.is_internal || cand.file == summary.file_id
                                });
                                if !is_sure
                                    || overrides.len() < found
                                    || lacks_body(sub, &method_short)
                                {
                                    certain = Some(false);
                                }
                                chosen.extend(overrides);
                            }
                        }
                        target_fids = without_copies(&chosen, summary.file_id);
                    }
                    let mut chain = transitive_bases(&cls).into_iter();
                    let lacks_one = chain.any(|class| lacks_body(&class, &method_short));
                    let uses_default = target_fids.iter().any(|func| {
                        indexed_funcs[func.0 as usize].f.explicit_param_count > call.arg_types.len()
                    });
                    is_guess |= in_doubt && fit > Fit::Unknown;
                    is_guess |= lacks_one && (fit != Fit::Exact || uses_default);
                    if is_guess {
                        certain = Some(false);
                    }
                    let class_of =
                        |func: &FuncId| indexed_funcs[func.0 as usize].f.class_name.as_deref();
                    let classes: BTreeSet<_> = target_fids.iter().map(class_of).collect();
                    let tied = target_fids.len() > if is_virt { classes.len() } else { 1 };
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
                        if tied {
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
                                self_args: SelfArg::Bound.into(),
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
                            self_args: SelfArg::None.into(),
                        },
                    );
                    continue;
                }

                // Case D: Qualified (`ns::f`, `::f`, `Widget::helper`) or unqualified free call (`f`).
                // Of the overloads that several namespaces bring, the arguments choose.
                let mut candidate_idxs: Vec<usize> = Vec::new();
                for name in &call.callee_names {
                    candidate_idxs.extend(functions_named(strip_template_args(name), f));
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
                        in_reach,
                        ..
                    } = find_targets(
                        &candidate_idxs,
                        &names,
                        may_be_member,
                        &call.arg_types,
                        &mut incomplete_set,
                    );
                    if in_reach {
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
                                self_args: SelfArg::None.into(),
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
                        self_args: SelfArg::None.into(),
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

/// Which of `overloads` a call with arguments of these types may mean: those that fit best, and how
/// well they do. Which conversion C++ prefers is not judged. `conversion` says whether an argument
/// of the second type converts to a parameter of the first, in a namespace.
fn fitting_overloads(
    overloads: &[&CppFuncSummary],
    arg_types: &[Option<String>],
    conversion: &dyn Fn(&str, &str, &str) -> Fit,
) -> (Vec<usize>, Fit) {
    let args: Vec<Option<String>> = arg_types
        .iter()
        .map(|ty| ty.as_deref().map(normalize_cpp_type))
        .collect();
    let rank = |f: &CppFuncSummary| {
        let count = f.param_types.len();
        // If a declaration elsewhere must have the default of an argument that is left out.
        let other_count = !(count - f.default_count..=count).contains(&args.len());
        if count < args.len() && !f.takes_more {
            return None;
        }
        // What lands in `...` is not followed.
        let mut worst = [Fit::Exact, Fit::Doubtful][usize::from(count < args.len())];
        for (param, arg) in f.param_types.iter().zip(&args) {
            worst = worst.max(match arg {
                Some(arg) if !f.is_template => fit(param, arg, |param, arg| {
                    conversion(param, arg, &f.namespace)
                })?,
                _ => Fit::Unknown,
            });
        }
        let needs_default = worst <= Fit::Unknown && count != args.len();
        Some((other_count, worst, needs_default))
    };
    let ranks: Vec<_> = overloads.iter().map(|f| rank(f)).collect();
    let Some(&best) = ranks.iter().flatten().min() else {
        return (Vec::new(), Fit::Doubtful);
    };
    let (other_count, mut fit, needs_default) = best;
    // One with `...` is meant if the conversion that another needs does not exist.
    let is_loose = fit > Fit::Unknown || needs_default;
    // C++ rejects a call that fits two overloads exactly, one of them with its default. They differ
    // in something that is not compared, such as `const` behind a pointer.
    let twin = (best.1 == Fit::Exact).then_some((other_count, Fit::Exact, true));
    let stays = |i: &usize| {
        ranks[*i].is_some_and(|rank| {
            rank == best || Some(rank) == twin || is_loose && overloads[*i].takes_more
        })
    };
    let fitting = (0..ranks.len()).filter(stays).collect();
    if other_count {
        fit = fit.max(Fit::Converted);
    }
    // One that fits better may have the defaults that it needs in a declaration elsewhere.
    if fit == Fit::Converted && ranks.iter().flatten().any(|rank| rank.1 < best.1) {
        fit = Fit::Doubtful;
    }
    (fitting, fit)
}

/// How well an argument fits a parameter, the best first.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    Exact,
    /// One of the types is not known.
    Unknown,
    Converted,
    /// It is not known whether the conversion exists.
    Doubtful,
}

fn is_number_type(ty: &str) -> bool {
    !ty.is_empty() && ty.split(' ').all(is_number_type_word)
}

/// The words of the basic type that `ty` is or points to, such that two spellings are equal.
fn basic_type(ty: &str) -> Option<Vec<&str>> {
    let mut words: Vec<&str> = ty.trim_end_matches('*').split(' ').collect();
    if !words.iter().all(|word| is_builtin_type_word(word)) {
        return None;
    }
    let is_char = words.contains(&"char");
    words.retain(|&word| word != "int" && (word != "signed" || is_char));
    words.sort_unstable();
    Some(words)
}

/// How an argument of the normalized type `arg` fits a parameter of the type `param`, if it can.
fn fit(param: &str, arg: &str, conversion: impl Fn(&str, &str) -> Fit) -> Option<Fit> {
    let is_pointer = |ty: &str| ty.ends_with('*');
    let is_auto = |ty: &str| ty.trim_end_matches('*') == "auto";
    // `T &` takes no value that a conversion made.
    let is_changed = param.ends_with('&');
    let param = &normalize_cpp_type(param);
    let same_template = param.contains('<')
        && arg.contains('<')
        && strip_template_args(param) == strip_template_args(arg);
    let same_name = without_std_prefix(param) == without_std_prefix(arg);
    if is_auto(param) || is_auto(arg) {
        return Some(Fit::Unknown);
    }
    if same_name || same_template || (param.as_str(), arg) == ("int", "0") {
        return Some(Fit::Exact);
    }
    if is_pointer(param) && is_number_type(arg)
        || is_number_type(param) && param != "bool" && is_pointer(arg)
    {
        return None;
    }
    if let [Some(to), Some(from)] = [param.as_str(), arg].map(basic_type) {
        let depth = |ty: &str| ty.chars().filter(|&c| c == '*').count();
        if to == from && depth(param) == depth(arg) {
            return Some(Fit::Exact);
        }
        if to != from && is_pointer(param) && is_pointer(arg) {
            return None;
        }
    }
    let fit = conversion(param, arg);
    let is_named = !is_number_type(param) && !is_pointer(param) && !param.starts_with("std::");
    let is_temporary = is_number_type(arg) || is_pointer(arg);
    let may_be_same = is_named && fit != Fit::Doubtful;
    (!is_changed || !is_temporary || may_be_same).then_some(fit)
}

/// The functions a call may mean.
struct Found {
    targets: Vec<FuncId>,
    /// There are functions that the call may mean, even if none of them fits.
    in_reach: bool,
    tied: bool,
    /// Set when they come from headers that were guessed, or may not fit: whether the call surely
    /// means one.
    certain: Option<bool>,
    fit: Fit,
}

/// Joins [`Found::certain`] of two sets of targets.
fn both_certain(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a && b),
        (a, b) => a.or(b),
    }
}

/// The resolution of a call that may mean functions of the project, of which `targets` fit.
fn resolution_of(targets: Vec<FuncId>, is_virtual: bool, certain: Option<bool>) -> CallResolution {
    match certain {
        _ if targets.is_empty() => CallResolution::Guessed {
            targets,
            certain: false,
        },
        Some(certain) => CallResolution::Guessed { targets, certain },
        None if is_virtual || targets.len() > 1 => CallResolution::PolymorphicMayTaint(targets),
        None => CallResolution::Resolved(targets),
    }
}

/// Whether a call by this name is a conversion to a built-in or standard type, or an operator
/// spelled like a call. None of these names can be a function of the project.
fn is_cpp_conversion(name: &str) -> bool {
    let name = without_std_prefix(name);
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

/// Whether `word` is part of the name of a type of numbers that are no addresses.
pub(crate) fn is_number_type_word(word: &str) -> bool {
    let word = word.strip_prefix("std::").unwrap_or(word);
    let is_exact = |digits: &str| matches!(digits, "8_t" | "16_t" | "32_t" | "64_t");
    let sized = word.trim_start_matches('u').strip_prefix("int");
    is_builtin_type_word(word)
        || matches!(word, "size_t" | "ssize_t" | "ptrdiff_t")
        || sized.is_some_and(is_exact)
}

/// Whether an unresolved call is a C or C++ library function whose effect is known: it only
/// returns a value derived from its receiver and arguments.
fn is_known_library_call(call: &CppCallHint) -> bool {
    let mut names = call.callee_names.iter();
    names.any(|name| is_known_library_name(call, strip_template_args(name)))
}

fn is_known_library_name(call: &CppCallHint, name: &str) -> bool {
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
    is_known_c_stdlib_fn(name)
        || matches!(
            without_std_prefix(name),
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
